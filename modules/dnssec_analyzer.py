"""DNSSEC inspection and independent chain-of-trust validation.

Presence of DNSKEY or DS records is reported as *configuration*. Validation is only
reported as succeeded when signatures were cryptographically checked from the IANA
root trust anchors down to the answer.
"""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass

import dns.dnssec
import dns.exception
import dns.flags
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from .dns_resolver import (
    DNSClient, QueryOutcome, RecursiveResolver, TraceResult, ZoneServers, ede_name, is_public_ip, text,
)
from .result_model import DnssecInfo, DnssecLink, RecordSet, Status

# RFC 8914 codes that denote a DNSSEC validation problem.
DNSSEC_EDE_CODES = {1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 25, 27}

SECURE, INSECURE, BOGUS, INDETERMINATE = "secure", "insecure", "bogus", "indeterminate"


@dataclass
class ZoneTrust:
    state: str
    keys: dns.rrset.RRset | None = None


def _signature(out: QueryOutcome, rrset: dns.rrset.RRset) -> dns.rrset.RRset | None:
    """RRSIG rrset covering ``rrset`` in the same response."""
    assert out.response is not None
    for section in (out.response.answer, out.response.authority):
        for candidate in section:
            if candidate.rdtype == dns.rdatatype.RRSIG and candidate.name == rrset.name \
                    and candidate.covers == rrset.rdtype:
                return candidate
    return None


class DnssecValidator:
    """Builds trust from the root downwards, asking authoritative servers directly."""

    def __init__(self, client: DNSClient, trace: TraceResult) -> None:
        self.client = client
        self.trace = trace
        self.links: list[DnssecLink] = []
        self._cache: dict[str, ZoneTrust] = {}

    def _ask(self, qname: str, qtype: str, zone: ZoneServers | None) -> QueryOutcome | None:
        """Ask up to two servers of ``zone``; responsive one first."""
        if zone is None:
            return None
        out = None
        for name, ip, _ in sorted(zone.servers, key=lambda s: s[1] != zone.responsive)[:2]:
            if not (is_public_ip(ip) or self.client.settings.allow_private_nameservers):
                continue
            out = self.client.query(qname, qtype, ip, server_name=name, component="Authoritative DNS Server",
                                    purpose="dnssec", recursive=False)
            if out.status in {Status.SUCCESS, Status.NODATA, Status.NXDOMAIN}:
                return out
        return out

    def _set(self, zone: str, state: str, detail: str, keys: dns.rrset.RRset | None = None) -> ZoneTrust:
        trust = ZoneTrust(state, keys)
        self._cache[zone] = trust
        self.links.append(DnssecLink(zone, state, detail))
        return trust

    def verify(self, out: QueryOutcome, rrset: dns.rrset.RRset, enclosing: str) -> tuple[str, str]:
        """Validate one rrset. The RRSIG signer tells us which zone must vouch for it."""
        sigs = _signature(out, rrset)
        kind = dns.rdatatype.to_text(rrset.rdtype)
        if sigs is None:
            trust = self.zone(enclosing)
            if trust.state == SECURE:
                return BOGUS, f"{kind} for {text(rrset.name)} is unsigned although {enclosing} is a signed zone"
            return trust.state, f"{kind} for {text(rrset.name)} is not signed"
        signer = sigs[0].signer
        if not rrset.name.is_subdomain(signer):
            return BOGUS, f"{kind} signature names an unrelated signer {text(signer)}"
        trust = self.zone(text(signer))
        if trust.state != SECURE or trust.keys is None:
            return trust.state, f"signer zone {text(signer)} is {trust.state}"
        try:
            dns.dnssec.validate(rrset, sigs, {trust.keys.name: trust.keys})
        except dns.dnssec.UnsupportedAlgorithm:
            return INDETERMINATE, f"{kind} is signed with an algorithm this build cannot check"
        except dns.dnssec.ValidationFailure as exc:
            return BOGUS, f"{kind} signature for {text(rrset.name)} did not validate: {exc}"
        return SECURE, f"{kind} signature for {text(rrset.name)} validated with {text(signer)} keys"

    def zone(self, zone: str) -> ZoneTrust:
        """Trust state and validated keys of a zone (recursive towards the root)."""
        if zone in self._cache:
            return self._cache[zone]
        self._cache[zone] = ZoneTrust(INDETERMINATE)  # guards against signer cycles
        if zone == ".":
            anchors = [_ds(a) for a in self.client.settings.trust_anchors]
            return self._keys_from_ds(zone, anchors, "IANA trust anchor")

        above = self.trace.closest(zone, strictly_above=True)
        out = self._ask(zone, "DS", above)
        if above is None or out is None or out.status not in {Status.SUCCESS, Status.NODATA}:
            reason = str(out.status) if out else "no reachable parent server"
            return self._set(zone, INDETERMINATE, f"DS lookup at the parent failed ({reason})")
        if out.status is Status.NODATA:
            parent = self.zone(above.zone)
            if parent.state in {SECURE, INSECURE}:
                return self._set(zone, INSECURE, f"Parent {above.zone} publishes no DS record: the zone is not "
                                                 "linked into the chain of trust")
            return self._set(zone, parent.state, f"No DS record, and parent {above.zone} is {parent.state}")
        assert out.meaning is not None and out.meaning.rrset is not None
        state, detail = self.verify(out, out.meaning.rrset, above.zone)
        if state != SECURE:
            return self._set(zone, state, detail)
        return self._keys_from_ds(zone, list(out.meaning.rrset), "DS record at the parent")

    def _keys_from_ds(self, zone: str, ds_records: list, origin: str) -> ZoneTrust:
        """Fetch DNSKEYs and accept them only if a DS-matched key signed the set."""
        out = self._ask(zone, "DNSKEY", self.trace.closest(zone))
        if out is None or out.status is not Status.SUCCESS or out.meaning is None or out.meaning.rrset is None:
            if out is not None and out.status is Status.NODATA:
                return self._set(zone, BOGUS, f"{origin} exists but the zone publishes no DNSKEY")
            return self._set(zone, INDETERMINATE, f"DNSKEY lookup failed ({out.status if out else 'no server'})")
        keys = out.meaning.rrset
        name = dns.name.from_text(zone)
        matched, unsupported = [], False
        for ds in ds_records:
            for key in keys:
                if dns.dnssec.key_id(key) != ds.key_tag or key.algorithm != ds.algorithm:
                    continue
                try:
                    made = dns.dnssec.make_ds(name, key, ds.digest_type, validating=True)
                except (dns.dnssec.UnsupportedAlgorithm, dns.exception.DNSException, ValueError):
                    unsupported = True
                    continue
                if made.digest == ds.digest:
                    matched.append(key)
        if not matched:
            if unsupported:
                return self._set(zone, INDETERMINATE, "DS digest type cannot be checked by this build")
            return self._set(zone, BOGUS, f"No DNSKEY in the zone matches the {origin}")
        sigs = _signature(out, keys)
        if sigs is None:
            return self._set(zone, BOGUS, "The DNSKEY set is not signed")
        trusted = dns.rrset.from_rdata_list(name, keys.ttl, matched)
        try:
            dns.dnssec.validate(keys, sigs, {name: trusted})
        except dns.dnssec.UnsupportedAlgorithm:
            return self._set(zone, INDETERMINATE, "DNSKEY set uses an algorithm this build cannot check")
        except dns.dnssec.ValidationFailure as exc:
            return self._set(zone, BOGUS, f"DNSKEY signature did not validate: {exc}")
        tags = ", ".join(str(dns.dnssec.key_id(k)) for k in matched)
        return self._set(zone, SECURE, f"Key {tags} matches the {origin}; DNSKEY signature validated", keys)


def _ds(value: str):
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, value)


def analyze_dnssec(
    domain: str, qtype: str, client: DNSClient, resolver: RecursiveResolver, trace: TraceResult,
    primary: QueryOutcome | None, records: dict[str, RecordSet],
) -> DnssecInfo:
    """Collect DNSSEC records and establish, where possible, a validation result."""
    info = DnssecInfo()
    if primary is not None and primary.responded:
        info.resolver_ad_flag = primary.has_flag(dns.flags.AD)
    enclosing = trace.closest(domain) if trace.zones else None
    own_zone = enclosing is not None and enclosing.zone != "." and \
        (enclosing.zone.count(".") > 0 or enclosing.zone == domain)
    if not own_zone:
        info.configured = "no" if trace.status is Status.NXDOMAIN else "unknown"
        info.validation = "not_applicable" if trace.status is Status.NXDOMAIN else "not_established"
        info.summary = ("The domain has no zone of its own, so it has no DNSSEC configuration."
                        if trace.status is Status.NXDOMAIN
                        else "The domain's zone was not reached, so DNSSEC could not be examined.")
        return info
    assert enclosing is not None
    info.zone = enclosing.zone

    validator = DnssecValidator(client, trace)
    trust = validator.zone(info.zone)
    _collect_records(info, validator, enclosing, records)

    state, detail = trust.state, ""
    if state == SECURE:
        state, detail = _verify_answer(validator, domain, qtype, enclosing)
        validator.links.append(DnssecLink(f"{domain} {qtype}", state, detail))
    info.chain = validator.links

    info.configured = "yes" if info.ds and info.dnskey else "partial" if info.ds or info.dnskey else "no"
    if trust.state == INDETERMINATE and not (info.ds or info.dnskey):
        info.configured = "unknown"
    broken = next((link for link in validator.links if link.state == BOGUS), None)
    if state == SECURE:
        info.validation = "succeeded"
        info.summary = f"Validated independently from the IANA root trust anchor. {detail}."
    elif state == BOGUS:
        info.validation = "failed"
        info.summary = f"Validation failed at {broken.zone}: {broken.detail}." if broken else detail
    elif state == INSECURE:
        info.validation = "not_applicable"
        info.summary = ("The zone publishes DNSKEY records but the parent has no DS record, so nothing links it to "
                        "the chain of trust." if info.dnskey else "The zone is not signed with DNSSEC.")
        info.summary += " The absence of DS was observed; its denial proof was not cryptographically checked."
    else:
        info.validation = "not_established"
        reason = detail or (validator.links[-1].detail if validator.links else "")
        info.summary = f"Validation could not be established: {reason}."

    if primary is not None and primary.status is Status.SERVFAIL:
        info.servfail_cause = explain_servfail(primary, resolver, info)
    return info


def _collect_records(info: DnssecInfo, validator: DnssecValidator, zone: ZoneServers,
                     records: dict[str, RecordSet]) -> None:
    """Fill the DS/DNSKEY/RRSIG/NSEC lists from authoritative responses."""
    above = validator.trace.closest(zone.zone, strictly_above=True)
    ds = validator._ask(zone.zone, "DS", above)
    if ds and ds.status is Status.SUCCESS and ds.meaning and ds.meaning.rrset:
        info.ds = [r.to_text() for r in ds.meaning.rrset]
    keys = validator._ask(zone.zone, "DNSKEY", zone)
    if keys and keys.status is Status.SUCCESS and keys.meaning and keys.meaning.rrset:
        for key in keys.meaning.rrset:
            role = "KSK" if key.flags & 1 else "ZSK"
            info.dnskey.append(f"{role} tag={dns.dnssec.key_id(key)} "
                               f"algorithm={dns.dnssec.algorithm_to_text(key.algorithm)}")
        sigs = _signature(keys, keys.meaning.rrset)
        info.rrsig += [_sig_text(s) for s in sigs or []]
    for record in records.get("RRSIG", RecordSet("RRSIG", "")).records:
        parts = record.value.split()
        line = f"covers={parts[0]} signer={parts[7].rstrip('.')} tag={parts[6]} expires={parts[4]}"
        if line not in info.rrsig:
            info.rrsig.append(line)
    if info.dnskey:
        # A single query for a random name reveals which denial-of-existence scheme is used.
        probe = validator._ask(f"dnsmapper-{secrets.token_hex(4)}.{zone.zone}", "A", zone)
        if probe and probe.response is not None:
            for rrset in probe.response.authority:
                if rrset.rdtype in {dns.rdatatype.NSEC, dns.rdatatype.NSEC3}:
                    kind = info.nsec if rrset.rdtype == dns.rdatatype.NSEC else info.nsec3
                    kind += [f"{text(rrset.name)} {r.to_text()}" for r in rrset]


def _sig_text(sig) -> str:
    expires = time.strftime("%Y%m%d%H%M%S", time.gmtime(sig.expiration))
    return (f"covers={dns.rdatatype.to_text(sig.type_covered)} signer={text(sig.signer)} "
            f"tag={sig.key_tag} expires={expires}")


def _verify_answer(validator: DnssecValidator, domain: str, qtype: str, zone: ZoneServers) -> tuple[str, str]:
    """Validate the signature on the answer (or on the SOA of a negative answer)."""
    out = validator._ask(domain, qtype, zone)
    if out is None or out.response is None or out.meaning is None:
        return INDETERMINATE, "The authoritative answer could not be fetched for signature checking"
    if out.meaning.chain:
        state, detail = validator.verify(out, out.meaning.chain[0], zone.zone)
        return state, detail + " (first CNAME only; targets in other zones are separate)"
    if out.meaning.rrset is not None:
        return validator.verify(out, out.meaning.rrset, zone.zone)
    soa = next((r for r in out.response.authority if r.rdtype == dns.rdatatype.SOA), None)
    if soa is not None:
        state, detail = validator.verify(out, soa, zone.zone)
        return state, detail + " (negative answer: SOA signature checked, NSEC denial proof not evaluated)"
    return INDETERMINATE, "The response carried nothing that could be validated"


def explain_servfail(primary: QueryOutcome, resolver: RecursiveResolver, info: DnssecInfo) -> str:
    """Establish whether SERVFAIL was caused by DNSSEC, using evidence only."""
    codes = [c for c, _ in primary.ede if c in DNSSEC_EDE_CODES]
    unchecked = resolver.lookup(primary.qname, primary.qtype, "dnssec", dnssec=False, checking_disabled=True)
    passes_unchecked = unchecked.status in {Status.SUCCESS, Status.NODATA}
    evidence = []
    if codes:
        evidence.append("the resolver reported Extended DNS Error " +
                        ", ".join(f"{c} ({ede_name(c)})" for c in codes))
    if passes_unchecked:
        evidence.append("the same query succeeds with validation disabled (CD=1)")
    if info.validation == "failed":
        evidence.append("independent validation also failed")
    if codes or (passes_unchecked and info.validation == "failed"):
        return "ESTABLISHED: DNSSEC validation failure (" + "; ".join(evidence) + ")."
    if passes_unchecked:
        return ("SUSPECTED: " + evidence[0] + ", which points to DNSSEC validation, "
                "but no independent evidence confirms it.")
    return "UNKNOWN: no evidence that DNSSEC caused the SERVFAIL; the underlying cause was not reported."
