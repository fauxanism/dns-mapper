"""Hop-by-hop CNAME chain discovery with loop detection and a depth limit."""
from __future__ import annotations

from .dns_records import STATUS_NOTES
from .dns_resolver import RecursiveResolver, text
from .result_model import CnameHop, Status


def analyze_chain(domain: str, resolver: RecursiveResolver, max_depth: int) -> list[CnameHop]:
    """Follow CNAMEs from ``domain``.

    Returns an empty list if the name has no CNAME. Otherwise the last hop is the
    terminal name (with addresses) or the point at which the chain broke.
    """
    hops: list[CnameHop] = []
    current = domain
    seen: set[str] = set()
    while True:
        if current in seen:
            hops.append(CnameHop(current, status=str(Status.CNAME_LOOP),
                                 note="This name already appears earlier in the chain."))
            return hops
        if len(hops) >= max_depth:
            hops.append(CnameHop(current, status=str(Status.CNAME_DEPTH),
                                 note=f"Stopped at the configured limit of {max_depth} CNAMEs."))
            return hops
        seen.add(current)
        # DO=1 matches the record table's query, so the first hop costs nothing extra.
        out = resolver.lookup(current, "CNAME", "cname" if hops else "records")
        rrset = out.meaning.rrset if out.meaning else None
        if out.status is Status.SUCCESS and rrset is not None:
            target = text(rrset[0].target)
            hops.append(CnameHop(current, target, rrset.ttl))
            current = target
            continue
        if not hops:
            return []
        if out.status is Status.NODATA:  # no further alias: this is the end of the chain
            ips, address = resolver.addresses(current, "cname")
            status = Status.SUCCESS if ips else address.status
            ttl = address.meaning.rrset.ttl if ips and address.meaning and address.meaning.rrset else None
            hops.append(CnameHop(current, ttl=ttl, status=str(status), ips=ips,
                                 note="" if ips else STATUS_NOTES.get(address.status, address.error)))
        else:
            hops.append(CnameHop(current, status=str(out.status),
                                 note=STATUS_NOTES.get(out.status, out.error)))
        return hops
