"""IP, mail and ownership details, plus the NetworkX infrastructure model."""
from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

import networkx as nx

from .config import Settings
from .dns_resolver import RecursiveResolver, text
from .nameserver_discovery import identify_provider
from .result_model import AnalysisResult, DNSRecord, IPInfo, MailServer, RecordSet, Status

log = logging.getLogger("dnsmapper.infrastructure")

SHARED_NOTE = "Address ownership is not website ownership: this may be CDN, cloud or shared hosting."


def third_party_lookup(ip: str, timeout: float) -> dict:
    """ASN (Team Cymru) and RDAP registry data for a public address, via ipwhois."""
    from ipwhois import IPWhois
    from ipwhois.asn import IPASN
    from ipwhois.exceptions import BaseIpwhoisException
    from ipwhois.net import Net
    try:
        return IPWhois(ip, timeout=timeout).lookup_rdap(depth=0, retry_count=0, rate_limit_timeout=0,
                                                        asn_methods=["dns", "whois", "http"])
    except BaseIpwhoisException as exc:
        # The registry (RDAP) may be busy while the ASN service still works: keep that part.
        data = IPASN(Net(ip, timeout=timeout)).lookup(retry_count=0, asn_methods=["dns", "whois"])
        data["partial"] = type(exc).__name__
        return data


def describe_ips(
    records: list[DNSRecord], resolver: RecursiveResolver, settings: Settings, want_intel: bool,
    lookup: Callable[[str, float], dict] = third_party_lookup,
) -> tuple[list[IPInfo], list[str]]:
    """PTR (DNS) and ASN/RDAP (third party) details for each resolved address."""
    unique: dict[str, DNSRecord] = {}
    for record in records:
        unique.setdefault(record.value, record)
    warnings: list[str] = []
    limit = settings.max_ip_lookups
    if len(unique) > limit:
        warnings.append(f"Only the first {limit} of {len(unique)} addresses were examined in detail.")

    def describe(item: tuple[int, tuple[str, DNSRecord]]) -> IPInfo:
        index, (ip, record) = item
        address = ipaddress.ip_address(ip)
        info = IPInfo(ip, address.version, record.hostname, note=SHARED_NOTE)
        if index >= limit:
            info.intel_status = "skipped (limit)"
            return info
        out = resolver.lookup(address.reverse_pointer, "PTR", "ptr", dnssec=False)
        info.ptr_status = str(out.status)
        if out.status is Status.SUCCESS and out.meaning and out.meaning.rrset is not None:
            info.ptr = sorted(text(r.target) for r in out.meaning.rrset)[:5]
        if not address.is_global:
            info.scope = "private" if address.is_private else "reserved"
            info.intel_status = "not applicable"
            info.note = "Private or reserved address: not reachable from the public internet."
            return info
        if not want_intel:
            return info
        try:
            data = lookup(ip, settings.ip_lookup_timeout)
        except Exception as exc:  # ipwhois raises many unrelated types; one failure must stay local
            log.info("IP intelligence for %s failed: %s", ip, type(exc).__name__)
            info.intel_status = ("rate limited" if "RateLimit" in type(exc).__name__
                                 else f"lookup failed ({type(exc).__name__})")
            return info
        network = data.get("network") or {}
        info.asn = data.get("asn") if data.get("asn") not in {None, "NA"} else ""
        info.as_org = data.get("asn_description") or ""
        info.prefix = data.get("asn_cidr") if data.get("asn_cidr") not in {None, "NA"} else ""
        info.country = data.get("asn_country_code") or ""
        info.network_name = network.get("name") or ""
        info.network_owner = ", ".join(data.get("entities") or [])[:120]
        info.intel_status = f"ASN only (RDAP: {data['partial']})" if data.get("partial") else "ok"
        return info

    with ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(describe, enumerate(unique.items()))), warnings


def describe_mail(mx: RecordSet | None, resolver: RecursiveResolver, limit: int = 6) -> list[MailServer]:
    """Addresses of MX hosts. A null MX (RFC 7505) is reported as such."""
    if mx is None or not mx.records:
        return []
    entries = sorted((int(r.value.split()[0]), text(r.value.split()[1])) for r in mx.records)

    def describe(entry: tuple[int, str]) -> MailServer:
        preference, host = entry
        if host == ".":
            return MailServer("(null MX: accepts no mail)", preference, status=str(Status.SUCCESS))
        ips, out = resolver.addresses(host, "mx-address")
        return MailServer(host, preference, ips, str(Status.SUCCESS if ips else out.status))

    with ThreadPoolExecutor(max_workers=6) as pool:
        return list(pool.map(describe, entries[:limit]))


def build_infrastructure_graph(result: AnalysisResult) -> nx.MultiDiGraph:
    """Model discovered relationships. Every edge corresponds to observed data.

    Node attributes: ``kind``, ``title``, ``lines``, ``state``. Edge attribute: ``label``.
    """
    g = nx.MultiDiGraph()
    root = "domain"

    def node(key: str, kind: str, title: str, lines: list[str] | None = None, state: str = "success") -> str:
        if key not in g:
            g.add_node(key, kind=kind, title=title, lines=lines or [], state=state)
        return key

    status = result.resolution_status
    state = ("success" if status == Status.SUCCESS.value else
             "warning" if status == Status.NODATA.value else "failure")
    node(root, "domain", result.display_name,
         [f"{result.query_type}: {status}" + (f" / {result.response_code}" if result.response_code else "")], state)

    if not result.validation.valid:
        node("invalid", "failure", "INVALID DOMAIN SYNTAX", [result.validation.error], "failure")
        g.add_edge(root, "invalid", label="rejected by validation")
        node("none", "unavailable", "No infrastructure examined", ["No DNS query was sent"], "not_attempted")
        g.add_edge("invalid", "none", label="not attempted")
        return g

    details = {i.ip: i for i in result.ip_info}

    def address(ip: str, ttl: int | None = None) -> str:
        info = details.get(ip)
        lines = [f"PTR {info.ptr[0]}"] if info and info.ptr else []
        if ttl is not None:
            lines.append(f"TTL {ttl}")
        key = node(f"ip:{ip}", "ip", ip, lines)
        if info and info.asn:
            owner = node(f"asn:{info.asn}", "asn", f"AS{info.asn.split()[0]}",
                         [info.as_org or "unknown organisation", "third-party data"])
            label = info.prefix or "announced by"
            if not g.has_edge(key, owner):
                g.add_edge(key, owner, label=label)
        return key

    # CNAME chain, then addresses hanging off the terminal name.
    holder = root
    broken = False
    for i, hop in enumerate(result.cname_chain):
        if i > 0:
            ok = hop.status == Status.SUCCESS.value
            loop_to = next((f"cname:{h.hostname}" if n else root for n, h in enumerate(result.cname_chain[:i])
                            if h.hostname == hop.hostname), None)
            previous = result.cname_chain[i - 1]
            label = f"CNAME, TTL {previous.ttl}"
            if hop.status == Status.CNAME_LOOP.value and loop_to:
                g.add_edge(holder, loop_to, label="CNAME LOOP", state="failure")
                broken = True
                break
            current = node(f"cname:{hop.hostname}", "cname", hop.hostname,
                           ["CNAME target"] if ok else [hop.status, hop.note], "success" if ok else "failure")
            g.add_edge(holder, current, label=label, state="success" if ok else "failure")
            holder = current

    shown = 0
    for kind in ("A", "AAAA"):
        records = result.records.get(kind, RecordSet(kind, "")).records
        for record in records[:6]:
            g.add_edge(holder, address(record.value, record.ttl), label=kind)
            shown += 1
        if len(records) > 6:
            extra = node(f"more:{kind}", "unavailable", f"+{len(records) - 6} more {kind} records",
                         ["see the records table"], "success")
            g.add_edge(holder, extra, label=kind)
    if not shown and not broken:
        a = result.records.get("A")
        reason = a.status if a else status
        attempted = reason != Status.NOT_ATTEMPTED.value
        no_ip = node("noip", "failure" if attempted else "unavailable", "No IP address",
                     [f"A / AAAA: {reason if attempted else status}"],
                     "warning" if reason == Status.NODATA.value else "failure" if attempted else "not_attempted")
        g.add_edge(holder, no_ip, label="A / AAAA")

    delegation = result.delegation
    if delegation.nameservers:
        zone = root
        if delegation.zone != result.domain:
            zone = node("zone", "zone", delegation.zone, ["enclosing DNS zone"])
            g.add_edge(root, zone, label="belongs to zone")
        for ns in delegation.nameservers:
            ok = ns.status == Status.SUCCESS.value and ns.authoritative
            lines = [", ".join(ns.ips[:2]) or "no address"]
            provider = ns.provider or identify_provider(ns.hostname)
            if provider:
                lines.append(f"{provider} (inferred)")
            if not ok:
                lines.append("not authoritative" if ns.status == Status.SUCCESS.value else ns.status)
            if ns.in_parent != ns.in_child and delegation.child_ns:
                lines.append("parent only" if ns.in_parent else "child only")
            key = node(f"ns:{ns.hostname}", "ns", ns.hostname, lines, "success" if ok else "failure")
            g.add_edge(zone, key, label="NS", state="success" if ok else "failure")
    else:
        key = node("nons", "unavailable", "No nameservers found", [delegation.note], "not_attempted")
        g.add_edge(root, key, label="NS")

    for mail in result.mail_servers:
        ok = mail.status == Status.SUCCESS.value
        key = node(f"mx:{mail.hostname}", "mx", mail.hostname,
                   [", ".join(mail.ips[:2]) or ("no address needed" if ok else mail.status)],
                   "success" if ok else "failure")
        g.add_edge(root, key, label=f"MX pref {mail.preference}")

    sec = result.dnssec
    colour = {"succeeded": "success", "failed": "failure", "not_established": "warning"}
    key = node("dnssec", "dnssec", "DNSSEC", [
        f"configured: {sec.configured}", f"validation: {sec.validation.replace('_', ' ')}",
        f"DS {len(sec.ds)} · DNSKEY {len(sec.dnskey)}",
    ], colour.get(sec.validation, "not_attempted"))
    g.add_edge(root, key, label="security")

    for sub in result.subdomains:
        origin = "guessed name, confirmed in DNS" if sub.origin == "guessed" and sub.verified \
            else sub.origin.replace("-", " ")
        lines = [f"source: {origin}",
                 ", ".join(sub.ips[:2]) if sub.ips else sub.status]
        key = node(f"sub:{sub.hostname}", "subdomain" if sub.verified else "unverified", sub.hostname,
                   lines + ([] if sub.verified else ["UNVERIFIED"]),
                   "success" if sub.verified else "not_attempted")
        g.add_edge(root, key, label="subdomain" if sub.verified else "unverified name")
    return g
