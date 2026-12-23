"""Retrieval of individual record types with precise per-type status."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import dns.flags
import dns.rdatatype
import dns.rrset

from .dns_resolver import DNSClient, QueryOutcome, RecursiveResolver, TraceResult, is_public_ip, text
from .result_model import DNSRecord, NegativeInfo, RecordSet, Status

DIRECT_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "DS", "DNSKEY")
ALL_TYPES = DIRECT_TYPES + ("RRSIG", "NSEC", "NSEC3", "PTR")
QUERYABLE_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "DS", "DNSKEY")


def rdata_text(rdata) -> str:
    """Readable value for a record; TXT strings are joined as applications see them."""
    if rdata.rdtype == dns.rdatatype.TXT:
        return b"".join(rdata.strings).decode("utf-8", "replace")
    value = rdata.to_text()
    if rdata.rdtype in {dns.rdatatype.CNAME, dns.rdatatype.NS, dns.rdatatype.PTR}:
        return text(value)
    return value


def rrset_records(rrset: dns.rrset.RRset) -> list[DNSRecord]:
    kind = dns.rdatatype.to_text(rrset.rdtype)
    return [DNSRecord(text(rrset.name), kind, rdata_text(r), rrset.ttl) for r in rrset]


STATUS_NOTES = {
    Status.NODATA: "The name exists but has no record of this type.",
    Status.NXDOMAIN: "The name does not exist.",
    Status.TIMEOUT: "No response was received; whether the record exists is unknown.",
    Status.SERVFAIL: "The server failed to answer; whether the record exists is unknown.",
    Status.REFUSED: "The server refused the query; whether the record exists is unknown.",
}


def record_set(out: QueryOutcome, source: str) -> RecordSet:
    """Convert a query outcome to a record set without losing the failure reason."""
    result = RecordSet(out.qtype, str(out.status), out.rcode, server=out.server_ip, source=source,
                       note=STATUS_NOTES.get(out.status, out.error))
    if out.meaning:
        if out.status is Status.SUCCESS and out.meaning.rrset is not None:
            result.records = rrset_records(out.meaning.rrset)
            result.note = f"Reached through CNAME to {out.meaning.final_name}." if out.meaning.chain else ""
        elif out.meaning.chain:
            result.note = f"Status applies to the CNAME target {out.meaning.final_name}. {result.note}"
    return result


def fetch_records(
    domain: str, client: DNSClient, resolver: RecursiveResolver, trace: TraceResult, resolver_ok: bool,
) -> dict[str, RecordSet]:
    """Query every supported type in parallel.

    If the recursive resolver is not answering but the trace found a working
    authoritative server, that server is asked instead and the source is labelled.
    """
    zone = trace.closest(domain) if trace.zones else None
    direct = bool(not resolver_ok and zone and zone.zone != "." and zone.responsive
                  and (is_public_ip(zone.responsive) or client.settings.allow_private_nameservers))

    def one(qtype: str) -> tuple[RecordSet, QueryOutcome]:
        if direct and zone:
            server = zone
            if qtype == "DS" and domain == zone.zone:  # DS lives on the parent side of the cut
                server = trace.closest(domain, strictly_above=True) or zone
            out = client.query(domain, qtype, server.responsive, component="Authoritative DNS Server",
                               purpose="records", recursive=False)
            return record_set(out, "authoritative server (resolver unavailable)"), out
        out = resolver.lookup(domain, qtype, "records")
        return record_set(out, "recursive resolver"), out

    with ThreadPoolExecutor(max_workers=6) as pool:
        pairs = list(pool.map(one, DIRECT_TYPES))
    results = {rs.type: rs for rs, _ in pairs}
    results["RRSIG"] = _signatures([out for _, out in pairs])
    return results


def _signatures(outcomes: list[QueryOutcome]) -> RecordSet:
    """RRSIGs are collected from DO=1 answers; asking for type RRSIG itself is unreliable."""
    found: dict[str, DNSRecord] = {}
    answered = False
    for out in outcomes:
        if out.response is None:
            continue
        answered = True
        for rrset in out.response.answer:
            if rrset.rdtype == dns.rdatatype.RRSIG:
                for record in rrset_records(rrset):
                    found.setdefault(record.value, record)
    note = "Collected from signed answers to the other queries."
    if found:
        return RecordSet("RRSIG", str(Status.SUCCESS), "NOERROR", list(found.values()),
                         source="answers requested with DO=1", note=note)
    status = Status.NODATA if answered else Status.NOT_ATTEMPTED
    return RecordSet("RRSIG", str(status), "NOERROR" if answered else "", source="answers requested with DO=1",
                     note="No signature accompanied any answer. Some resolvers remove them."
                     if answered else "No answers were available to inspect.")


def negative_info(out: QueryOutcome | None, responder: str) -> NegativeInfo | None:
    """SOA and negative-caching TTL from an NXDOMAIN or NODATA response (RFC 2308)."""
    if out is None or out.response is None or out.meaning is None or \
            out.status not in {Status.NXDOMAIN, Status.NODATA}:
        return None
    info = NegativeInfo(out.meaning.final_name, responder, out.server_ip, observed_at=out.completed_at)
    soa = next((r for r in out.response.authority if r.rdtype == dns.rdatatype.SOA), None)
    if soa is not None:
        info.soa_owner = text(soa.name)
        info.soa = soa[0].to_text()
        info.negative_ttl = min(soa.ttl, soa[0].minimum)
    return info
