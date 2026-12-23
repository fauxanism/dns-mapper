"""Orchestrates one complete analysis and always returns a drawable result."""
from __future__ import annotations

import ipaddress
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from . import diagnostics
from .cname_analyzer import analyze_chain
from .config import Settings
from .dns_records import ALL_TYPES, QUERYABLE_TYPES, fetch_records, negative_info, rrset_records
from .dns_resolver import (
    DNSClient, IterativeTracer, QueryOutcome, RecursiveResolver, TraceResult, Transport,
    system_resolvers, unattempted_stage,
)
from .dnssec_analyzer import analyze_dnssec
from .domain_validator import validate_domain
from .infrastructure import describe_ips, describe_mail, third_party_lookup
from .nameserver_discovery import discover_nameservers
from .query_logger import QueryLogger, build_timeline
from .result_model import (
    AnalysisResult, DNSRecord, RecordSet, ServerAttempt, Stage, StageState, Status, utc_now,
)
from .subdomains import discover_subdomains

log = logging.getLogger("dnsmapper.analyzer")


@dataclass
class Options:
    """Per-request choices."""

    query_type: str = "A"
    resolver: str = ""                # empty = configured or system resolver
    ip_intelligence: bool = True
    subdomains: bool = False


def parse_resolver(value: str) -> str:
    """Normalise a user-supplied resolver address; raises ``ValueError`` if invalid."""
    return str(ipaddress.ip_address(value.strip())) if value.strip() else ""


class DomainAnalyzer:
    """Runs every phase. An error in one phase becomes a warning, not a crash."""

    def __init__(self, settings: Settings | None = None, transport: Transport | None = None,
                 ip_lookup: Callable[[str, float], dict] = third_party_lookup) -> None:
        self.settings = settings or Settings()
        self.transport = transport
        self.ip_lookup = ip_lookup

    def analyze(self, raw_domain: str, options: Options | None = None) -> AnalysisResult:
        options = options or Options()
        if options.query_type not in QUERYABLE_TYPES:
            raise ValueError(f"unsupported query type: {options.query_type}")
        validation = validate_domain(raw_domain)
        result = AnalysisResult(validation.ascii_name, options.query_type, validation)
        trace, primary = TraceResult(), []
        if validation.valid:
            trace, primary = self._resolve(result, options)
        else:
            self._reject(result)
        diagnostics.set_failure_stage(result, trace)
        result.conceptual_stages = diagnostics.conceptual_stages(result)
        result.diagnostic = diagnostics.explain(result, trace, primary)
        for kind in ALL_TYPES:
            result.records.setdefault(kind, RecordSet(kind, str(Status.NOT_ATTEMPTED), note="Not queried."))
        result.completed_at = utc_now()
        result.timeline = build_timeline(result)
        return result

    # -- phases ------------------------------------------------------------------

    @staticmethod
    def _reject(result: AnalysisResult) -> None:
        """Invalid syntax: record the failed validation and the untouched stages."""
        result.resolution_status = str(Status.INVALID_SYNTAX)
        reason = "Not contacted: the input failed validation."
        result.observed_stages = [
            Stage("validation", "validation", "Domain Validation", str(StageState.FAILURE), note=result.validation.error),
            unattempted_stage("resolver", "", reason), unattempted_stage("root", ".", reason),
            unattempted_stage("tld", "", reason), unattempted_stage("authoritative", "", reason),
        ]
        result.dnssec.validation = "not_applicable"
        result.dnssec.summary = "Not examined, because the input is not a valid domain name."
        result.delegation.note = "Not examined, because the input is not a valid domain name."

    def _resolve(self, result: AnalysisResult, options: Options) -> tuple[TraceResult, list[QueryOutcome]]:
        settings, domain, qtype = self.settings, result.domain, options.query_type
        logger = QueryLogger()
        client = DNSClient(settings, logger, self.transport)
        chosen = parse_resolver(options.resolver)
        servers = [chosen] if chosen else list(settings.resolvers) or system_resolvers()
        resolver = RecursiveResolver(client, servers)
        result.observed_stages = [
            Stage("validation", "validation", "Domain Validation", str(StageState.SUCCESS), note="Syntax is valid")]

        def guarded(label: str, action: Callable[[], Any], fallback: Any) -> Any:
            try:
                return action()
            except Exception as exc:  # isolation boundary between phases
                log.exception("%s failed", label)
                result.warnings.append(f"{label} could not be completed ({type(exc).__name__}: {exc}).")
                return fallback

        primary = resolver.resolve_primary(domain, qtype)
        self._apply_primary(result, primary)
        trace = guarded("Iterative trace", lambda: IterativeTracer(client, resolver).trace(domain, qtype),
                        TraceResult())
        result.trace_status = str(trace.status)
        result.observed_stages += trace.stages
        self._number(result)

        last = primary[-1] if primary else None
        resolver_ok = bool(last and last.responded and last.status not in {Status.REFUSED, Status.NO_RECURSION})
        if not resolver_ok:
            resolver.active = None  # do not repeat a failure for every supporting lookup

        if result.resolution_status == Status.NXDOMAIN.value and result.final_name == domain:
            for kind in ALL_TYPES:
                result.records[kind] = RecordSet(
                    kind, str(Status.NXDOMAIN), "NXDOMAIN" if kind == qtype else "", server=last.server_ip,
                    source="recursive resolver" if kind == qtype else "inferred",
                    note="The name does not exist." if kind == qtype else
                    "Not queried: NXDOMAIN applies to every record type (RFC 8020).")
        else:
            result.records = guarded(
                "Record discovery", lambda: fetch_records(domain, client, resolver, trace, resolver_ok), {})
            if resolver_ok:
                result.cname_chain = guarded(
                    "CNAME analysis", lambda: analyze_chain(domain, resolver, settings.max_cname_depth), [])
                self._apply_chain(result)

        negative = guarded("Negative answer analysis", lambda: self._negative(trace, last), None)
        result.negative = negative
        result.delegation = guarded(
            "Nameserver discovery", lambda: discover_nameservers(domain, client, resolver, trace), result.delegation)
        result.dnssec = guarded("DNSSEC analysis", lambda: analyze_dnssec(
            domain, qtype, client, resolver, trace, last, result.records), result.dnssec)
        self._denial_records(result)

        addresses = [r for t in ("A", "AAAA") for r in result.records.get(t, RecordSet(t, "")).records]
        wanted = options.ip_intelligence and settings.ip_intelligence
        result.ip_info, notes = guarded(
            "IP analysis", lambda: describe_ips(addresses, resolver, settings, wanted, self.ip_lookup), ([], []))
        result.warnings += notes
        self._pointer_records(result)
        result.mail_servers = guarded(
            "Mail server analysis", lambda: describe_mail(result.records.get("MX"), resolver), [])
        if options.subdomains:
            if result.resolution_status == Status.NXDOMAIN.value or not resolver_ok:
                result.subdomain_note = "Skipped: the domain does not exist or no resolver is available."
            else:
                result.subdomains, result.subdomain_note = guarded(
                    "Subdomain discovery", lambda: discover_subdomains(result, resolver, settings), ([], "Failed."))
        result.query_log = logger.entries
        result.warnings += trace.warnings
        diagnostics.compare_views(result, trace)
        if any("limit" in o.error or "deadline" in o.error for o in primary):
            result.warnings.append("A configured query limit was reached.")
        return trace, primary

    # -- small steps ---------------------------------------------------------------

    @staticmethod
    def _apply_primary(result: AnalysisResult, primary: list[QueryOutcome]) -> None:
        """Record what the client saw."""
        stage = Stage("resolver", "resolver", "Recursive DNS Resolver", str(StageState.SUCCESS))
        result.observed_stages.append(stage)
        if not primary:
            stage.state, stage.attempted = str(StageState.FAILURE), False
            stage.note = "No recursive resolver is configured on this computer."
            result.resolution_status = str(Status.NETWORK_ERROR)
            return
        for out in primary:
            kind = {Status.SUCCESS: "answer", Status.NODATA: "nodata", Status.NXDOMAIN: "nxdomain",
                    Status.TIMEOUT: "timeout"}.get(out.status, "error")
            stage.servers.append(ServerAttempt(
                out.server_ip, out.server_ip, out.qname, out.qtype, str(out.status), kind, rcode=out.rcode,
                attempts=out.attempts, timeout_s=out.timeout_s, duration_ms=out.duration_ms,
                transport=out.transport, summary=out.error or out.rcode, contacted=out.attempts > 0))
        last = primary[-1]
        result.resolution_status, result.response_code = str(last.status), last.rcode
        result.final_name = last.meaning.final_name if last.meaning else result.domain
        if last.status is Status.SUCCESS and last.meaning and last.meaning.rrset is not None:
            result.answers = rrset_records(last.meaning.rrset)
            if len(primary) > 1:
                stage.state = str(StageState.WARNING)
                stage.note = f"{len(primary) - 1} resolver(s) did not respond before this one answered."
        elif last.status in {Status.NODATA, Status.NXDOMAIN}:
            stage.state = str(StageState.WARNING)
            stage.note = f"Relayed {last.status} to the client."
        else:
            stage.state = str(StageState.FAILURE)

    @staticmethod
    def _apply_chain(result: AnalysisResult) -> None:
        """A loop is often hidden behind SERVFAIL; name it when the chain proves it."""
        if not result.cname_chain or result.query_type == "CNAME":
            return
        end = result.cname_chain[-1].status
        if end in {Status.CNAME_LOOP.value, Status.CNAME_DEPTH.value} and not result.answers:
            result.resolution_status = end

    @staticmethod
    def _negative(trace: TraceResult, last: QueryOutcome | None):
        """Prefer the authoritative source of a negative answer over the relayed copy."""
        if trace.outcome is not None and trace.status in {Status.NXDOMAIN, Status.NODATA}:
            found = negative_info(trace.outcome, trace.outcome.server_name)
            if found:
                return found
        return negative_info(last, "recursive resolver") if last else None

    @staticmethod
    def _denial_records(result: AnalysisResult) -> None:
        for kind, values in (("NSEC", result.dnssec.nsec), ("NSEC3", result.dnssec.nsec3)):
            if kind in result.records and result.records[kind].source == "inferred":
                continue
            records = [DNSRecord(v.split(" ", 1)[0], kind, v.split(" ", 1)[1], 0) for v in values]
            if records:
                note = "Taken from the signed denial for a random, nonexistent name (TTL not recorded)."
                result.records[kind] = RecordSet(kind, str(Status.SUCCESS), "", records, source="authoritative server",
                                                 note=note)
            else:
                signed = bool(result.dnssec.dnskey)
                result.records[kind] = RecordSet(
                    kind, str(Status.NODATA if signed else Status.NOT_ATTEMPTED),
                    note="Not used by this zone." if signed else "Not requested: no DNSKEY was found for the zone.")

    @staticmethod
    def _pointer_records(result: AnalysisResult) -> None:
        if result.records.get("PTR") and result.records["PTR"].source == "inferred":
            return
        looked = [i for i in result.ip_info if i.ptr_status != Status.NOT_ATTEMPTED.value]
        records = [DNSRecord(i.ip, "PTR", name, 0) for i in looked for name in i.ptr]
        status = Status.SUCCESS if records else Status(looked[0].ptr_status) if looked else Status.NOT_ATTEMPTED
        result.records["PTR"] = RecordSet(
            "PTR", str(status), records=records, source="recursive resolver",
            note="Reverse lookups of the resolved addresses (TTL not recorded)." if looked
            else "There was no address to look up.")

    @staticmethod
    def _number(result: AnalysisResult) -> None:
        """Number queries and responses in the order they happened."""
        counter = 0
        for stage in result.observed_stages:
            for server in stage.servers:
                if not server.contacted:
                    continue
                counter += 1
                server.query_number = counter
                if server.kind != "timeout" and server.rcode:
                    counter += 1
                    server.response_number = counter
