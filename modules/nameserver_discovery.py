"""Delegation analysis: parent versus child NS sets and direct nameserver checks."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import dns.flags
import dns.rdatatype

from .dns_resolver import DNSClient, QueryOutcome, RecursiveResolver, TraceResult, is_public_ip, text
from .result_model import DelegationInfo, NameserverInfo, Status

# Nameserver hostname fragments that identify a DNS operator. The UI labels these as
# inferred from the hostname, not confirmed.
PROVIDERS: tuple[tuple[str, str], ...] = (
    ("awsdns-", "Amazon Route 53"), (".cloudflare.com", "Cloudflare DNS"),
    ("googledomains.com", "Google Cloud DNS / Domains"), (".google.com", "Google"),
    ("azure-dns.", "Microsoft Azure DNS"), (".akam.net", "Akamai Edge DNS"),
    ("akamaiedge.net", "Akamai"), (".nsone.net", "NS1 (IBM)"), (".ultradns.", "UltraDNS (Vercara)"),
    (".dynect.net", "Oracle Dyn"), ("domaincontrol.com", "GoDaddy"),
    ("registrar-servers.com", "Namecheap"), ("dnsimple", "DNSimple"),
    ("digitalocean.com", "DigitalOcean"), (".gandi.net", "Gandi"), (".ovh.net", "OVHcloud"),
    ("vercel-dns.com", "Vercel"), ("dnsmadeeasy.com", "DNS Made Easy"),
    ("hostinger", "Hostinger"), ("dns-parking.com", "Hostinger"), ("wordpress.com", "WordPress.com"),
    (".facebook.com", "Meta (self-hosted)"), (".yahoo.com", "Yahoo (self-hosted)"),
    ("iana-servers.net", "IANA"), ("hetzner", "Hetzner"), ("linode.com", "Linode / Akamai"),
    ("he.net", "Hurricane Electric"), ("alidns.com", "Alibaba Cloud DNS"), ("dnspod.net", "DNSPod (Tencent)"),
)


def identify_provider(hostname: str) -> str:
    """Guess the DNS operator from a nameserver hostname; empty if unknown."""
    padded = "." + hostname.lower()
    return next((name for fragment, name in PROVIDERS if fragment in padded), "")


def _ns_names(out: QueryOutcome) -> list[str]:
    if out.status is Status.SUCCESS and out.meaning and out.meaning.rrset is not None:
        return sorted(text(r.target) for r in out.meaning.rrset)
    return []


def discover_nameservers(
    domain: str, client: DNSClient, resolver: RecursiveResolver, trace: TraceResult,
) -> DelegationInfo:
    """Inspect the zone that contains ``domain``."""
    info = DelegationInfo()
    enclosing = trace.closest(domain) if trace.zones else None
    if enclosing is None or enclosing.zone == "." or (enclosing.zone.count(".") == 0 and domain != enclosing.zone):
        info.note = ("No delegation to the domain was found, so there are no nameservers to examine."
                     if trace.status is Status.NXDOMAIN
                     else "The iterative trace did not reach the domain's own zone.")
        return info
    info.zone, info.parent_zone = enclosing.zone, enclosing.parent
    info.parent_ns = sorted(enclosing.ns_names)
    known = {name: ip for name, ip, _ in enclosing.servers}

    if enclosing.responsive:
        out = client.query(info.zone, "NS", enclosing.responsive, component="Authoritative DNS Server",
                           purpose="nameserver", recursive=False)
        info.child_ns = _ns_names(out)
        if not info.child_ns:
            info.note = f"The child zone's own NS query returned {out.status}."
    else:
        info.note = "No nameserver answered, so the child zone's NS records could not be read."

    if info.child_ns:
        parent, child = set(info.parent_ns), set(info.child_ns)
        info.only_in_parent = sorted(parent - child)
        info.only_in_child = sorted(child - parent)
        info.consistent = parent == child

    names = sorted(set(info.parent_ns) | set(info.child_ns))
    limit = client.settings.max_nameservers
    if len(names) > limit:
        info.note = (info.note + f" Only the first {limit} of {len(names)} nameservers were checked.").strip()

    def check(name: str) -> NameserverInfo:
        ns = NameserverInfo(name, in_parent=name in info.parent_ns, in_child=name in info.child_ns,
                            provider=identify_provider(name))
        ns.ips, address = resolver.addresses(name, "ns-address")
        if name in known and known[name] not in ns.ips:
            ns.ips.insert(0, known[name])
        if not ns.ips:
            ns.status, ns.note = str(address.status), "The nameserver's address could not be resolved."
            return ns
        ip = known.get(name) or ns.ips[0]
        if not (is_public_ip(ip) or client.settings.allow_private_nameservers):
            ns.note = "Not contacted: the address is private or reserved."
            return ns
        ns.queried_ip = ip
        out = client.query(info.zone, "SOA", ip, server_name=name, component="Authoritative DNS Server",
                           purpose="nameserver", recursive=False)
        ns.status, ns.rcode = str(out.status), out.rcode
        ns.duration_ms = out.duration_ms if out.responded else None
        if out.responded:
            ns.authoritative = out.has_flag(dns.flags.AA)
            if not ns.authoritative:
                ns.note = "Answered without the AA flag: not authoritative for this zone (lame)."
            if out.status is Status.SUCCESS and out.meaning and out.meaning.rrset is not None:
                ns.soa_serial = out.meaning.rrset[0].serial
        else:
            ns.note = f"Unreachable: {out.error} after {out.attempts} attempt(s)."
        return ns

    with ThreadPoolExecutor(max_workers=6) as pool:
        info.nameservers = list(pool.map(check, names[:limit]))
    serials = {n.soa_serial for n in info.nameservers if n.soa_serial is not None}
    if len(serials) > 1:
        info.note = (info.note + " Nameservers report different SOA serials "
                     "(normal during propagation, or on some managed DNS platforms).").strip()
    return info
