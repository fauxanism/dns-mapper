"""Runtime configuration, loaded from environment variables / ``.env``."""
from __future__ import annotations

import os
from dataclasses import dataclass, field

# IANA root hints (https://www.internic.net/domain/named.root).
ROOT_HINTS: tuple[tuple[str, str], ...] = (
    ("a.root-servers.net", "198.41.0.4"),
    ("b.root-servers.net", "170.247.170.2"),
    ("c.root-servers.net", "192.33.4.12"),
    ("d.root-servers.net", "199.7.91.13"),
    ("e.root-servers.net", "192.203.230.10"),
    ("f.root-servers.net", "192.5.5.241"),
    ("g.root-servers.net", "192.112.36.4"),
    ("h.root-servers.net", "198.97.190.53"),
    ("i.root-servers.net", "192.36.148.17"),
    ("j.root-servers.net", "192.58.128.30"),
    ("k.root-servers.net", "193.0.14.129"),
    ("l.root-servers.net", "199.7.83.42"),
    ("m.root-servers.net", "202.12.27.33"),
)

# DS form of the IANA root trust anchors (KSK-2017 and KSK-2024).
# Source: https://data.iana.org/root-anchors/root-anchors.xml
ROOT_TRUST_ANCHORS: tuple[str, ...] = (
    "20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D",
    "38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16",
)


def _number(name: str, default: float, low: float, high: float) -> float:
    """Read a numeric variable, clamped to a safe range."""
    try:
        value = float(os.environ.get(name, "") or default)
    except ValueError:
        value = default
    return max(low, min(high, value))


def _flag(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    return default if not raw else raw in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    """All tunable limits. Defaults are deliberately conservative."""

    dns_timeout: float = 2.0
    dns_attempts: int = 2
    resolvers: tuple[str, ...] = ()  # empty = use the operating system's resolver
    max_queries: int = 220
    analysis_deadline: float = 75.0
    max_cname_depth: int = 10
    max_servers_per_zone: int = 3
    max_nameservers: int = 8
    max_ip_lookups: int = 12
    max_subdomains: int = 20
    ip_intelligence: bool = True
    ip_lookup_timeout: float = 6.0
    # When False, nameservers on private/reserved addresses are never contacted.
    allow_private_nameservers: bool = False
    render_timeout: float = 40.0
    root_hints: tuple[tuple[str, str], ...] = ROOT_HINTS
    trust_anchors: tuple[str, ...] = field(default=ROOT_TRUST_ANCHORS)

    @classmethod
    def from_env(cls) -> "Settings":
        """Build settings from environment variables (see ``.env.example``)."""
        resolvers = tuple(
            r.strip() for r in os.environ.get("DNS_RESOLVERS", "").split(",") if r.strip()
        )
        return cls(
            dns_timeout=_number("DNS_TIMEOUT", 2.0, 0.2, 15),
            dns_attempts=int(_number("DNS_ATTEMPTS", 2, 1, 5)),
            resolvers=resolvers,
            max_queries=int(_number("MAX_QUERIES", 220, 10, 1000)),
            analysis_deadline=_number("ANALYSIS_DEADLINE", 75, 5, 300),
            max_cname_depth=int(_number("MAX_CNAME_DEPTH", 10, 1, 30)),
            max_servers_per_zone=int(_number("MAX_SERVERS_PER_ZONE", 3, 1, 13)),
            max_nameservers=int(_number("MAX_NAMESERVERS", 8, 1, 20)),
            max_ip_lookups=int(_number("MAX_IP_LOOKUPS", 12, 0, 30)),
            max_subdomains=int(_number("MAX_SUBDOMAINS", 20, 1, 60)),
            ip_intelligence=_flag("IP_INTELLIGENCE", True),
            ip_lookup_timeout=_number("IP_LOOKUP_TIMEOUT", 6, 1, 30),
            allow_private_nameservers=_flag("ALLOW_PRIVATE_NAMESERVERS", False),
        )
