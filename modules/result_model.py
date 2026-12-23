"""Standardised analysis result shared by the DNS engine, UI, exports and diagrams.

Nothing in this module knows about DNS sockets or Graphviz. A result is valid (and
drawable) even if it contains no successful records at all.
"""
from __future__ import annotations

import enum
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def utc_now() -> str:
    """Current UTC time, ISO-8601 with milliseconds."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Status(str, enum.Enum):
    """Outcome of a query or of a whole resolution."""

    SUCCESS = "SUCCESS"
    NODATA = "NODATA"                  # NOERROR: name exists, type does not
    NXDOMAIN = "NXDOMAIN"
    SERVFAIL = "SERVFAIL"
    REFUSED = "REFUSED"
    TIMEOUT = "TIMEOUT"
    NETWORK_ERROR = "NETWORK_ERROR"
    NO_RECURSION = "NO_RECURSION"      # server returned a referral instead of resolving
    OTHER_RCODE = "OTHER_RCODE"        # FORMERR, NOTIMP, ... (rcode kept verbatim)
    MALFORMED = "MALFORMED"
    CNAME_LOOP = "CNAME_LOOP"
    CNAME_DEPTH = "CNAME_DEPTH"
    LAME = "LAME"                      # server is not authoritative for a delegated zone
    INVALID_SYNTAX = "INVALID_SYNTAX"
    NOT_ATTEMPTED = "NOT_ATTEMPTED"

    def __str__(self) -> str:
        return self.value


class StageState(str, enum.Enum):
    """Visual/semantic state of a resolution stage."""

    SUCCESS = "success"
    FAILURE = "failure"
    WARNING = "warning"
    NOT_ATTEMPTED = "not_attempted"

    def __str__(self) -> str:
        return self.value


@dataclass
class ValidationResult:
    raw_input: str
    valid: bool
    ascii_name: str = ""
    unicode_name: str = ""
    error_code: str = ""
    error: str = ""
    notes: list[str] = field(default_factory=list)


@dataclass
class QueryLogEntry:
    """One packet exchange (or attempt) that this application really made."""

    seq: int
    purpose: str
    component: str
    qname: str
    qtype: str
    server_name: str
    server_ip: str
    recursion_desired: bool
    attempt: int
    max_attempts: int
    timeout_s: float
    started_at: str
    completed_at: str = ""
    duration_ms: float = 0.0
    transport: str = "UDP"
    rcode: str = ""
    status: str = ""
    flags: str = ""
    answers: list[str] = field(default_factory=list)
    detail: str = ""


@dataclass
class ServerAttempt:
    """One server contacted during resolution, with numbered query and response."""

    server_name: str
    server_ip: str
    qname: str
    qtype: str
    status: str
    kind: str                     # answer|referral|cname|nodata|nxdomain|error|timeout|lame|skipped
    query_number: int = 0
    response_number: int = 0      # 0 = no response was received
    rcode: str = ""
    authoritative: bool = False
    attempts: int = 1
    timeout_s: float = 0.0
    duration_ms: float = 0.0
    transport: str = "UDP"
    summary: str = ""
    address_source: str = ""
    contacted: bool = True


@dataclass
class Stage:
    """A step in resolution. ``attempted=False`` means no packet was ever sent."""

    id: str
    kind: str                     # validation|resolver|root|tld|intermediate|authoritative
    title: str
    state: str
    zone: str = ""
    attempted: bool = True
    is_failure_point: bool = False
    note: str = ""
    servers: list[ServerAttempt] = field(default_factory=list)


@dataclass
class ConceptualStage:
    """Textbook DNS step, explicitly separated from what was observed."""

    step: int
    source: str
    destination: str
    description: str
    evidence: str


@dataclass
class DNSRecord:
    hostname: str
    type: str
    value: str
    ttl: int


@dataclass
class RecordSet:
    type: str
    status: str
    rcode: str = ""
    records: list[DNSRecord] = field(default_factory=list)
    server: str = ""
    source: str = ""
    note: str = ""


@dataclass
class NegativeInfo:
    """Details taken from the SOA in a negative response (RFC 2308)."""

    name: str
    responder: str
    responder_ip: str
    soa_owner: str = ""
    soa: str = ""
    negative_ttl: int | None = None
    observed_at: str = ""


@dataclass
class NameserverInfo:
    hostname: str
    ips: list[str] = field(default_factory=list)
    in_parent: bool = False
    in_child: bool = False
    queried_ip: str = ""
    status: str = Status.NOT_ATTEMPTED.value
    rcode: str = ""
    authoritative: bool | None = None
    soa_serial: int | None = None
    duration_ms: float | None = None
    provider: str = ""
    note: str = ""


@dataclass
class DelegationInfo:
    zone: str = ""
    parent_zone: str = ""
    parent_ns: list[str] = field(default_factory=list)
    child_ns: list[str] = field(default_factory=list)
    only_in_parent: list[str] = field(default_factory=list)
    only_in_child: list[str] = field(default_factory=list)
    consistent: bool | None = None
    note: str = ""
    nameservers: list[NameserverInfo] = field(default_factory=list)


@dataclass
class CnameHop:
    hostname: str
    target: str = ""
    ttl: int | None = None
    status: str = Status.SUCCESS.value
    ips: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class IPInfo:
    ip: str
    version: int
    hostname: str = ""
    scope: str = "global"
    ptr: list[str] = field(default_factory=list)       # DNS-derived
    ptr_status: str = Status.NOT_ATTEMPTED.value       # DNS-derived
    asn: str = ""                                      # third-party
    as_org: str = ""                                   # third-party
    prefix: str = ""                                   # third-party
    network_name: str = ""                             # third-party
    network_owner: str = ""                            # third-party
    country: str = ""                                  # third-party
    intel_status: str = "not requested"
    note: str = ""


@dataclass
class MailServer:
    hostname: str
    preference: int
    ips: list[str] = field(default_factory=list)
    status: str = Status.NOT_ATTEMPTED.value


@dataclass
class Subdomain:
    hostname: str
    origin: str       # dns-data | certificate-transparency | guessed
    verified: bool
    status: str
    ips: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class DnssecLink:
    zone: str
    state: str        # secure|insecure|bogus|indeterminate
    detail: str


@dataclass
class DnssecInfo:
    configured: str = "unknown"            # yes|partial|no|unknown
    validation: str = "not_established"    # succeeded|failed|not_applicable|not_established
    summary: str = "DNSSEC was not examined."
    zone: str = ""
    ds: list[str] = field(default_factory=list)
    dnskey: list[str] = field(default_factory=list)
    rrsig: list[str] = field(default_factory=list)
    nsec: list[str] = field(default_factory=list)
    nsec3: list[str] = field(default_factory=list)
    resolver_ad_flag: bool | None = None
    servfail_cause: str = ""
    chain: list[DnssecLink] = field(default_factory=list)


@dataclass
class Diagnostic:
    headline: str = ""
    explanation: str = ""
    evidence: list[str] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)


@dataclass
class AnalysisResult:
    """The single object exchanged between every part of the application."""

    domain: str
    query_type: str
    validation: ValidationResult
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: str = field(default_factory=utc_now)
    completed_at: str = ""
    resolution_status: str = Status.NOT_ATTEMPTED.value
    response_code: str = ""
    final_name: str = ""
    answers: list[DNSRecord] = field(default_factory=list)
    observed_stages: list[Stage] = field(default_factory=list)
    conceptual_stages: list[ConceptualStage] = field(default_factory=list)
    failure_stage: str = ""
    failure_stage_title: str = ""
    trace_status: str = Status.NOT_ATTEMPTED.value
    cache_note: str = ""
    diagnostic: Diagnostic = field(default_factory=Diagnostic)
    negative: NegativeInfo | None = None
    records: dict[str, RecordSet] = field(default_factory=dict)
    delegation: DelegationInfo = field(default_factory=DelegationInfo)
    cname_chain: list[CnameHop] = field(default_factory=list)
    mail_servers: list[MailServer] = field(default_factory=list)
    ip_info: list[IPInfo] = field(default_factory=list)
    subdomains: list[Subdomain] = field(default_factory=list)
    subdomain_note: str = "Subdomain discovery was not requested."
    dnssec: DnssecInfo = field(default_factory=DnssecInfo)
    warnings: list[str] = field(default_factory=list)
    query_log: list[QueryLogEntry] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)

    @property
    def succeeded(self) -> bool:
        return self.resolution_status == Status.SUCCESS.value

    @property
    def display_name(self) -> str:
        return self.domain or self.validation.raw_input or "(empty input)"

    @property
    def successful_records(self) -> list[DNSRecord]:
        return [r for rs in self.records.values() for r in rs.records]

    @property
    def failed_queries(self) -> list[QueryLogEntry]:
        ok = {Status.SUCCESS.value}
        return [q for q in self.query_log if q.status not in ok]

    @property
    def timeouts(self) -> list[QueryLogEntry]:
        return [q for q in self.query_log if q.status == Status.TIMEOUT.value]

    def stage(self, kind: str) -> Stage | None:
        """First stage of the given kind, if any."""
        return next((s for s in self.observed_stages if s.kind == kind), None)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable form, including failed queries and timeout details."""
        data = asdict(self)
        data["successful_records"] = [asdict(r) for r in self.successful_records]
        data["failed_queries"] = [asdict(q) for q in self.failed_queries]
        data["timeout_details"] = [asdict(q) for q in self.timeouts]
        return data
