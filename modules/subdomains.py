"""Optional subdomain discovery with explicit provenance for every name."""
from __future__ import annotations

import logging
import secrets
import time
from concurrent.futures import ThreadPoolExecutor

import requests

from .config import Settings
from .dns_resolver import RecursiveResolver
from .domain_validator import validate_domain
from .result_model import AnalysisResult, Status, Subdomain

log = logging.getLogger("dnsmapper.subdomains")

# Deliberately tiny: a courtesy check of conventional names, not a brute-force list.
COMMON_LABELS = ("www", "mail", "api", "blog", "shop", "docs", "support", "status", "cdn", "m")


def certificate_names(domain: str, timeout: float = 12.0) -> set[str]:
    """Names that appear in public Certificate Transparency logs (crt.sh)."""
    for attempt in range(2):
        response = requests.get("https://crt.sh/", params={"q": domain, "output": "json", "exclude": "expired"},
                                headers={"User-Agent": "DNS-Mapper/1.0"}, timeout=timeout)
        if response.status_code < 500:
            break
        if attempt == 0:
            time.sleep(1.5)  # crt.sh is often briefly overloaded: one polite retry
    response.raise_for_status()
    names: set[str] = set()
    for row in response.json()[:5000]:
        names.update(str(row.get("name_value", "")).lower().split("\n"))
    return names


def _belongs(name: str, domain: str) -> bool:
    return name.endswith("." + domain) and "*" not in name and validate_domain(name).valid


def discover_subdomains(
    result: AnalysisResult, resolver: RecursiveResolver, settings: Settings, fetch=certificate_names,
) -> tuple[list[Subdomain], str]:
    """Collect candidate names from three sources and verify each with DNS."""
    domain = result.domain
    candidates: dict[str, str] = {}
    observed = [h.hostname for h in result.cname_chain] + [n.hostname for n in result.delegation.nameservers] + \
        [m.hostname for m in result.mail_servers] + [p for i in result.ip_info for p in i.ptr]
    for name in observed:
        if _belongs(name, domain):
            candidates.setdefault(name, "dns-data")
    notes = []
    try:
        logged = sorted((n for n in fetch(domain) if _belongs(n, domain)), key=lambda n: (n.count("."), n))
        for name in logged:
            candidates.setdefault(name, "certificate-transparency")
        notes.append(f"{len(logged)} name(s) found in Certificate Transparency logs.")
    except (requests.RequestException, ValueError) as exc:
        log.info("crt.sh lookup failed: %s", type(exc).__name__)
        notes.append(f"Certificate Transparency lookup failed ({type(exc).__name__}).")
    # Keep room for guessed names, which would otherwise be pushed out by long CT lists.
    room = max(settings.max_subdomains - len(COMMON_LABELS), 1)
    dropped = max(len(candidates) - room, 0)
    candidates = dict(list(candidates.items())[:room])
    for label in COMMON_LABELS:
        candidates.setdefault(f"{label}.{domain}", "guessed")

    # If a random name resolves, the zone has a wildcard and guesses prove nothing.
    random_ips, _ = resolver.addresses(f"dnsmapper-{secrets.token_hex(5)}.{domain}", "subdomain")
    wildcard = bool(random_ips)
    if wildcard:
        notes.append("The zone answers for random names (wildcard), so guessed names stay unverified.")

    def check(item: tuple[str, str]) -> Subdomain:
        name, origin = item
        ips, out = resolver.addresses(name, "subdomain")
        exists = out.status in {Status.SUCCESS, Status.NODATA}
        sub = Subdomain(name, origin, exists and not (wildcard and origin == "guessed"), str(out.status), ips)
        if wildcard and origin == "guessed":
            sub.note = "Indistinguishable from the wildcard answer."
        return sub

    with ThreadPoolExecutor(max_workers=6) as pool:
        checked = list(pool.map(check, candidates.items()))
    # Guesses that do not exist are noise; every externally reported name is kept.
    kept = [s for s in checked if s.origin != "guessed" or s.verified]
    if dropped:
        notes.append(f"{dropped} further name(s) were not checked (configured limit).")
    return sorted(kept, key=lambda s: (not s.verified, s.hostname)), " ".join(notes)
