"""DNS engine: low-level client, recursive (stub) lookups and an iterative trace.

Two different things are observed and never mixed up:

* :class:`RecursiveResolver` sends RD=1 queries to a recursive resolver, exactly as a
  browser/OS would. What that resolver does upstream cannot be seen from here.
* :class:`IterativeTracer` sends RD=0 queries itself to root, TLD and authoritative
  servers. Those exchanges are real, but they are *ours*, not the resolver's.
"""
from __future__ import annotations

import ipaddress
import random
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import dns.rrset

from .config import Settings
from .query_logger import QueryLogger
from .result_model import ServerAttempt, Stage, StageState, Status

# transport(query, ip, timeout) -> (response, used_tcp); injectable for tests.
Transport = Callable[[dns.message.Message, str, float], tuple[dns.message.Message, bool]]


def network_transport(query: dns.message.Message, ip: str, timeout: float) -> tuple[dns.message.Message, bool]:
    """Send a query over UDP/53, retrying over TCP if the answer was truncated."""
    return dns.query.udp_with_fallback(
        query, ip, timeout=timeout, port=53, ignore_unexpected=True, ignore_errors=True
    )


def text(name: dns.name.Name | str) -> str:
    """Lower-case presentation form without the trailing dot ('.' for the root)."""
    value = str(name).lower()
    return value if value == "." else value.rstrip(".")


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


@dataclass
class Interpretation:
    """Meaning of a response for one specific (name, type) question."""

    status: Status
    final_name: str
    chain: list[dns.rrset.RRset] = field(default_factory=list)   # CNAME rrsets, in order
    rrset: dns.rrset.RRset | None = None
    looped: bool = False
    compact_denial: bool = False


NXNAME = 128  # RFC 9824 pseudo-type: "this name does not exist"


def signals_nxname(response: dns.message.Message, name: dns.name.Name) -> bool:
    """True for compact denial of existence: rcode NOERROR, but NSEC carries NXNAME."""
    nsec = response.get_rrset(response.authority, name, dns.rdataclass.IN, dns.rdatatype.NSEC)
    if nsec is None:
        return False
    block, offset, mask = NXNAME // 256, (NXNAME % 256) // 8, 0x80 >> (NXNAME % 8)
    return any(window == block and len(bits) > offset and bits[offset] & mask
               for rdata in nsec for window, bits in rdata.windows)


def interpret(response: dns.message.Message, qname: str, qtype: str) -> Interpretation:
    """Classify a response, following any CNAMEs contained in its answer section."""
    rdtype = dns.rdatatype.from_text(qtype)
    name = dns.name.from_text(qname)
    chain: list[dns.rrset.RRset] = []
    seen = {name}
    found = None
    looped = False
    while True:
        found = response.get_rrset(response.answer, name, dns.rdataclass.IN, rdtype)
        if found is not None:
            break
        alias = response.get_rrset(response.answer, name, dns.rdataclass.IN, dns.rdatatype.CNAME)
        if alias is None:
            break
        chain.append(alias)
        name = alias[0].target
        if name in seen:
            looped = True
            break
        seen.add(name)

    rcode = response.rcode()
    compact = rcode == dns.rcode.NOERROR and found is None and not looped and signals_nxname(response, name)
    if looped:
        status = Status.CNAME_LOOP
    elif compact:
        status = Status.NXDOMAIN
    elif rcode == dns.rcode.NOERROR:
        if found is not None:
            status = Status.SUCCESS
        else:
            soa = any(r.rdtype == dns.rdatatype.SOA for r in response.authority)
            referral = any(r.rdtype == dns.rdatatype.NS for r in response.authority)
            recursive = bool(response.flags & dns.flags.RA)
            unresolved = referral and not soa and not recursive and not response.flags & dns.flags.AA
            status = Status.NO_RECURSION if unresolved else Status.NODATA
    elif rcode == dns.rcode.NXDOMAIN:
        status = Status.NXDOMAIN
    elif rcode == dns.rcode.SERVFAIL:
        status = Status.SERVFAIL
    elif rcode == dns.rcode.REFUSED:
        status = Status.REFUSED
    else:
        status = Status.OTHER_RCODE
    return Interpretation(status, text(name), chain, found, looped, compact)


@dataclass
class QueryOutcome:
    """Result of asking one server one question (including retries)."""

    qname: str
    qtype: str
    server_name: str
    server_ip: str
    status: Status
    rcode: str = ""
    response: dns.message.Message | None = None
    meaning: Interpretation | None = None
    attempts: int = 0
    duration_ms: float = 0.0
    timeout_s: float = 0.0
    transport: str = "UDP"
    ede: list[tuple[int, str]] = field(default_factory=list)
    error: str = ""
    completed_at: str = ""

    @property
    def responded(self) -> bool:
        return self.response is not None

    def has_flag(self, flag: dns.flags.Flag) -> bool:
        return self.response is not None and bool(self.response.flags & flag)


class DNSClient:
    """Sends logged, budgeted queries. Failures are returned, never raised."""

    def __init__(self, settings: Settings, logger: QueryLogger, transport: Transport | None = None) -> None:
        self.settings = settings
        self.logger = logger
        self.transport = transport or network_transport
        self._deadline = time.monotonic() + settings.analysis_deadline
        self._sent = 0
        self._lock = threading.Lock()
        self._memo: dict[tuple, QueryOutcome] = {}

    def _take_budget(self) -> str:
        """Reserve one packet; returns a reason if a limit has been reached."""
        with self._lock:
            if self._sent >= self.settings.max_queries:
                return f"query limit of {self.settings.max_queries} reached"
            if time.monotonic() > self._deadline:
                return f"analysis deadline of {self.settings.analysis_deadline:g} s reached"
            self._sent += 1
        return ""

    def query(
        self, qname: str, qtype: str, server_ip: str, *, server_name: str = "", component: str = "DNS server",
        purpose: str = "records", recursive: bool = False, dnssec: bool = True,
        checking_disabled: bool = False, attempts: int | None = None,
    ) -> QueryOutcome:
        """Ask ``server_ip`` for ``qname``/``qtype``. Identical questions are memoised."""
        key = (qname, qtype, server_ip, recursive, dnssec, checking_disabled)
        with self._lock:
            if key in self._memo:
                return self._memo[key]

        tries = attempts or self.settings.dns_attempts
        out = QueryOutcome(qname, qtype, server_name or server_ip, server_ip, Status.NOT_ATTEMPTED,
                           timeout_s=self.settings.dns_timeout)
        use_edns = True
        attempt = 0
        while attempt < tries:
            reason = self._take_budget()
            if reason:
                if attempt == 0:
                    out.error = reason
                    return out  # not memoised: nothing was sent
                break
            attempt += 1
            out.attempts = attempt
            message = dns.message.make_query(
                qname, qtype, use_edns=0 if use_edns else -1, want_dnssec=dnssec and use_edns, payload=1232
            )
            if not recursive:
                message.flags &= ~dns.flags.RD
            else:
                message.flags |= dns.flags.AD  # RFC 6840: "tell me if you validated this"
            if checking_disabled:
                message.flags |= dns.flags.CD
            entry = self.logger.start(
                purpose=purpose, component=component, qname=qname, qtype=qtype,
                server_name=out.server_name, server_ip=server_ip, recursion_desired=recursive,
                attempt=attempt, max_attempts=tries, timeout_s=self.settings.dns_timeout,
            )
            begun = time.monotonic()
            try:
                response, tcp = self.transport(message, server_ip, self.settings.dns_timeout)
            except dns.exception.Timeout:
                out.status, out.error = Status.TIMEOUT, "no response"
                self._close(entry, out, begun)
                continue
            except OSError as exc:
                out.status, out.error = Status.NETWORK_ERROR, exc.strerror or str(exc) or type(exc).__name__
                self._close(entry, out, begun)
                break
            except (dns.exception.DNSException, EOFError, ValueError) as exc:
                out.status, out.error = Status.MALFORMED, f"{type(exc).__name__}: {exc}"
                self._close(entry, out, begun)
                break

            out.response, out.error = response, ""
            out.rcode = dns.rcode.to_text(response.rcode())
            out.transport = "TCP" if tcp else "UDP"
            out.meaning = interpret(response, qname, qtype)
            out.status = out.meaning.status
            out.ede = [(int(o.code), o.text or "") for o in response.options if isinstance(o, dns.edns.EDEOption)]
            self._close(entry, out, begun)
            if use_edns and out.rcode in {"FORMERR", "NOTIMP", "BADVERS"} and attempt < tries:
                use_edns = False  # very old servers reject EDNS: retry once without it
                continue
            break
        with self._lock:
            self._memo[key] = out
        return out

    def _close(self, entry, out: QueryOutcome, begun: float) -> None:
        seconds = time.monotonic() - begun
        out.duration_ms = round(seconds * 1000, 1)
        detail = out.error
        answers: list[str] = []
        flags = ""
        if out.response is not None and not out.error:
            flags = dns.flags.to_text(out.response.flags)
            answers = [f"{text(r.name)} {r.ttl} {dns.rdatatype.to_text(r.rdtype)} {d.to_text()[:160]}"
                       for r in out.response.answer for d in r][:20]
            detail = out.rcode
            if out.status not in {Status.SUCCESS} and str(out.status) != out.rcode:
                detail = f"{out.rcode} ({describe_empty(out)})"
            if out.ede:
                detail += "; " + "; ".join(f"EDE {c} {ede_name(c)}" + (f": {t}" if t else "") for c, t in out.ede)
        self.logger.finish(entry, seconds, transport=out.transport, rcode=out.rcode if not out.error else "",
                           status=str(out.status), flags=flags, answers=answers, detail=detail)
        out.completed_at = entry.completed_at


def describe_empty(out: QueryOutcome) -> str:
    """Short meaning of a NOERROR response that carried no direct answer."""
    if out.response is not None and out.status in {Status.NODATA, Status.NO_RECURSION}:
        ns = next((r for r in out.response.authority if r.rdtype == dns.rdatatype.NS), None)
        soa = any(r.rdtype == dns.rdatatype.SOA for r in out.response.authority)
        if ns is not None and not soa and not out.has_flag(dns.flags.AA):
            return f"referral to {text(ns.name)}"
    return str(out.status)


def ede_name(code: int) -> str:
    """Readable name of an RFC 8914 Extended DNS Error code."""
    try:
        return dns.edns.EDECode(code).name.replace("_", " ").title()
    except ValueError:
        return "Unknown"


def system_resolvers() -> list[str]:
    """Recursive resolver addresses configured in the operating system."""
    try:
        return [str(ns) for ns in dns.resolver.Resolver().nameservers][:3]
    except (dns.exception.DNSException, OSError):
        return []


class RecursiveResolver:
    """Stub resolver: tries the configured recursive resolvers in order."""

    def __init__(self, client: DNSClient, servers: list[str]) -> None:
        self.client = client
        self.servers = servers
        self.active: str | None = servers[0] if servers else None

    def resolve_primary(self, qname: str, qtype: str) -> list[QueryOutcome]:
        """Client-style lookup. Moves to the next resolver only when one is silent."""
        outcomes = []
        for ip in self.servers:
            out = self.client.query(qname, qtype, ip, component="Recursive resolver",
                                    purpose="recursive", recursive=True, dnssec=False)
            outcomes.append(out)
            if out.responded:
                self.active = ip
                break
        return outcomes

    def lookup(self, qname: str, qtype: str, purpose: str = "records", **kwargs) -> QueryOutcome:
        """Supporting lookup through the resolver that is known to work."""
        if not self.active:
            return QueryOutcome(qname, qtype, "", "", Status.NOT_ATTEMPTED, error="no recursive resolver available")
        return self.client.query(qname, qtype, self.active, component="Recursive resolver",
                                 purpose=purpose, recursive=True, **kwargs)

    def addresses(self, hostname: str, purpose: str = "address") -> tuple[list[str], QueryOutcome]:
        """IPv4 then IPv6 addresses of a host, plus the A outcome for diagnostics."""
        ips: list[str] = []
        first = self.lookup(hostname, "A", purpose, dnssec=False)
        ips += addresses_in(first)
        if first.status in {Status.SUCCESS, Status.NODATA}:
            second = self.lookup(hostname, "AAAA", purpose, dnssec=False)
            ips += addresses_in(second)
            if not addresses_in(first) and ips:
                return ips, second
        return ips, first


def addresses_in(out: QueryOutcome) -> list[str]:
    """Addresses in the final A/AAAA rrset of an outcome."""
    if out.status is Status.SUCCESS and out.meaning and out.meaning.rrset is not None:
        return [r.address for r in out.meaning.rrset if hasattr(r, "address")]
    return []


@dataclass
class ZoneServers:
    """Servers for a zone as learned from a referral (or the root hints)."""

    zone: str
    servers: list[tuple[str, str, str]]          # (hostname, ip, where the address came from)
    ns_names: list[str] = field(default_factory=list)
    parent: str = ""
    responsive: str = ""                         # ip of the server that answered


@dataclass
class TraceResult:
    status: Status = Status.NOT_ATTEMPTED
    stages: list[Stage] = field(default_factory=list)
    zones: dict[str, ZoneServers] = field(default_factory=dict)
    failure_stage: str = ""
    final_zone: str = ""
    final_name: str = ""
    outcome: QueryOutcome | None = None          # the terminal response
    chain: list[dns.rrset.RRset] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    intercepted: bool = False

    def closest(self, name: str, *, strictly_above: bool = False) -> ZoneServers | None:
        """Deepest known zone enclosing ``name``."""
        target = dns.name.from_text(name)
        best = None
        for zone, info in self.zones.items():
            z = dns.name.from_text(zone)
            if target.is_subdomain(z) and not (strictly_above and target == z):
                if best is None or len(z) > len(dns.name.from_text(best.zone)):
                    best = info
        return best


STAGE_TITLES = {
    "root": "Root DNS Server", "tld": "TLD DNS Server",
    "intermediate": "Parent Zone Server", "authoritative": "Authoritative DNS Server",
}


def _depth(zone: str) -> int:
    return 0 if zone == "." else zone.count(".") + 1


class IterativeTracer:
    """Walks the delegation chain from the root using non-recursive queries."""

    def __init__(self, client: DNSClient, resolver: RecursiveResolver) -> None:
        self.client = client
        self.resolver = resolver
        self.settings = client.settings

    def trace(self, qname: str, qtype: str) -> TraceResult:
        """Follow referrals until an answer, a negative answer, or a dead end."""
        result = TraceResult(final_name=qname)
        hints = list(self.settings.root_hints)
        random.shuffle(hints)  # spread load over the root servers
        result.zones["."] = ZoneServers(".", [(n, ip, "root hints") for n, ip in hints],
                                        [n for n, _ in hints])
        zone, current = ".", qname
        visited_names = {qname}

        for _ in range(8 + 4 * self.settings.max_cname_depth):  # hard stop against referral games
            stage, action, out, payload = self._ask_zone(result, zone, current, qtype)
            result.stages.append(stage)
            result.final_zone, result.outcome = zone, out
            if action == "fail":
                result.status = Status(stage.servers[-1].status) if stage.servers else Status.NOT_ATTEMPTED
                result.failure_stage = stage.id
                break
            if action == "referral":
                child, names, glue = payload
                result.zones[child] = self._zone_servers(child, names, glue, zone)
                zone = child
                continue
            assert out is not None and out.meaning is not None
            result.chain += out.meaning.chain
            result.final_name = out.meaning.final_name
            if action == "cname":
                target = payload
                if target in visited_names:
                    self._fail(result, stage, Status.CNAME_LOOP, f"CNAME loop: {target} was already visited")
                    break
                if len(result.chain) >= self.settings.max_cname_depth:
                    self._fail(result, stage, Status.CNAME_DEPTH,
                               f"stopped after {len(result.chain)} CNAMEs (configured maximum)")
                    break
                visited_names.add(target)
                current = target
                zone = result.closest(target).zone  # the root always matches
                continue
            result.status = out.status
            if out.status is Status.CNAME_LOOP:
                self._fail(result, stage, Status.CNAME_LOOP, "The answer contains a CNAME loop")
            elif out.status is not Status.SUCCESS:
                result.failure_stage = stage.id
                stage.state = str(StageState.WARNING if out.status is Status.NODATA else StageState.FAILURE)
            break
        else:
            result.status = Status.OTHER_RCODE
            result.warnings.append("The iterative trace was stopped after too many referrals.")
            if result.stages:
                result.failure_stage = result.stages[-1].id

        self._name_final_stage(result)
        self._add_unattempted(result, current)
        return result

    # -- helpers ---------------------------------------------------------------

    @staticmethod
    def _fail(result: TraceResult, stage: Stage, status: Status, note: str) -> None:
        result.status, result.failure_stage = status, stage.id
        stage.state, stage.note = str(StageState.FAILURE), note

    @staticmethod
    def _name_final_stage(result: TraceResult) -> None:
        """The deepest stage that ends the trace is the authoritative one."""
        for stage in result.stages:
            if stage.kind == "intermediate" and any(
                s.kind in {"answer", "cname", "nodata", "nxdomain"} for s in stage.servers
            ):
                stage.kind, stage.title = "authoritative", STAGE_TITLES["authoritative"]
        if result.stages and result.stages[-1].kind == "intermediate":
            result.stages[-1].kind, result.stages[-1].title = "authoritative", STAGE_TITLES["authoritative"]

    @staticmethod
    def _add_unattempted(result: TraceResult, name: str) -> None:
        """Add grey placeholders for levels that were never reached."""
        if result.status is Status.SUCCESS:
            return
        kinds = {s.kind for s in result.stages}
        labels = name.split(".")
        reason = ("Not contacted: the parent reported that the name does not exist, so there is no delegation."
                  if result.status is Status.NXDOMAIN
                  else "Not contacted: resolution stopped at an earlier stage.")
        if "tld" not in kinds:
            result.stages.append(unattempted_stage("tld", labels[-1], reason))
        if "authoritative" not in kinds and len(labels) > 1:
            result.stages.append(unattempted_stage("authoritative", "", reason))

    def _zone_servers(self, zone: str, names: list[str], glue: dict[str, list[str]], parent: str) -> ZoneServers:
        """Turn NS names plus glue into addresses, preferring IPv4 glue."""
        servers: list[tuple[str, str, str]] = []
        for name in names:
            ips = sorted(glue.get(name, []), key=lambda ip: ":" in ip)
            if ips:
                servers.append((name, ips[0], f"glue from {parent}"))
        limit = self.settings.max_servers_per_zone
        for name in names:
            if len(servers) >= limit:
                break
            if name not in glue:
                ips, _ = self.resolver.addresses(name, "ns-address")
                if ips:
                    servers.append((name, ips[0], "recursive resolver (no glue)"))
        return ZoneServers(zone, servers, names, parent)

    def _ask_zone(self, result: TraceResult, zone: str, qname: str, qtype: str):
        """Ask a zone's servers in turn until one gives a usable response."""
        depth = _depth(zone)
        kind = "root" if depth == 0 else "tld" if depth == 1 else "intermediate"
        stage = Stage(id=f"trace-{len(result.stages) + 1}", kind=kind, title=STAGE_TITLES[kind],
                      state=str(StageState.SUCCESS), zone=zone)
        info = result.zones[zone]
        if not info.servers:
            stage.state = str(StageState.FAILURE)
            stage.note = "No address could be found for any delegated nameserver."
            for name in info.ns_names[: self.settings.max_servers_per_zone] or ["(no nameserver)"]:
                stage.servers.append(ServerAttempt(
                    name, "", qname, qtype, str(Status.NOT_ATTEMPTED), "skipped",
                    summary="nameserver address could not be resolved", contacted=False))
            return stage, "fail", None, None

        failures = 0
        # A server that already answered for this zone is reused first, as a cache would.
        ordered = sorted(info.servers, key=lambda s: s[1] != info.responsive)
        for name, ip, source in ordered[: self.settings.max_servers_per_zone]:
            if not (is_public_ip(ip) or self.settings.allow_private_nameservers):
                stage.servers.append(ServerAttempt(
                    name, ip, qname, qtype, str(Status.NOT_ATTEMPTED), "skipped", address_source=source,
                    summary="not contacted: private or reserved address", contacted=False))
                failures += 1
                continue
            out = self.client.query(qname, qtype, ip, server_name=name, component=STAGE_TITLES[kind],
                                    purpose="trace", recursive=False)
            action, payload, attempt = self._classify(result, out, zone, qname, qtype)
            attempt.address_source = source
            stage.servers.append(attempt)
            if action != "retry":
                info.responsive = ip
                if failures:
                    stage.state = str(StageState.WARNING)
                    stage.note = f"{failures} server(s) failed before {name} answered."
                return stage, action, out, payload
            failures += 1
        stage.state = str(StageState.FAILURE)
        stage.note = f"None of the {len(stage.servers)} nameserver(s) tried gave a usable response."
        return stage, "fail", None, None

    def _classify(self, result: TraceResult, out: QueryOutcome, zone: str, qname: str, qtype: str):
        """Decide what a zone server's response means for the walk."""
        attempt = ServerAttempt(
            out.server_name, out.server_ip, qname, qtype, str(out.status), "error", rcode=out.rcode,
            authoritative=out.has_flag(dns.flags.AA), attempts=out.attempts, timeout_s=out.timeout_s,
            duration_ms=out.duration_ms, transport=out.transport, contacted=out.attempts > 0,
        )
        if not out.responded:
            attempt.kind = "timeout" if out.status is Status.TIMEOUT else "error"
            attempt.summary = out.error
            return "retry", None, attempt
        response, meaning = out.response, out.meaning
        assert response is not None and meaning is not None

        if zone == "." and (out.has_flag(dns.flags.RA) or (response.answer and _depth(qname) > 1)):
            result.intercepted = True

        if out.status in {Status.SERVFAIL, Status.REFUSED, Status.OTHER_RCODE}:
            attempt.summary = out.rcode
            return "retry", None, attempt

        zone_name = dns.name.from_text(zone)
        in_zone = dns.name.from_text(meaning.final_name).is_subdomain(zone_name)
        if meaning.chain and meaning.rrset is None and not meaning.looped:
            soa = next((r for r in response.authority if r.rdtype == dns.rdatatype.SOA), None)
            settled = in_zone and (out.status is Status.NXDOMAIN or soa is not None)
            if not settled:
                attempt.kind, attempt.status = "cname", str(Status.SUCCESS)
                attempt.summary = f"CNAME → {meaning.final_name}"
                return "cname", meaning.final_name, attempt
        if out.status is Status.CNAME_LOOP:
            attempt.summary = "CNAME loop"
            return "done", None, attempt
        if out.status is Status.SUCCESS:
            attempt.kind = "answer"
            attempt.summary = f"{len(meaning.rrset)} {qtype} record(s), TTL {meaning.rrset.ttl}"
            return "done", None, attempt
        if out.status is Status.NXDOMAIN:
            attempt.kind, attempt.summary = "nxdomain", f"{meaning.final_name} does not exist"
            if meaning.compact_denial:
                attempt.summary += " (signalled by NXNAME, RFC 9824)"
            return "done", None, attempt

        # NOERROR without an answer: referral, NODATA, or a lame server.
        soa = any(r.rdtype == dns.rdatatype.SOA for r in response.authority)
        for rrset in response.authority:
            if rrset.rdtype != dns.rdatatype.NS or soa:
                continue
            child = rrset.name
            if child != zone_name and child.is_subdomain(zone_name) and \
                    dns.name.from_text(qname).is_subdomain(child):
                names = sorted(text(r.target) for r in rrset)
                glue: dict[str, list[str]] = {}
                for extra in response.additional:
                    if extra.rdtype in {dns.rdatatype.A, dns.rdatatype.AAAA} and text(extra.name) in names:
                        glue.setdefault(text(extra.name), []).extend(r.address for r in extra)
                attempt.kind, attempt.status = "referral", str(Status.SUCCESS)
                attempt.summary = f"referral to {text(child)} ({len(names)} NS)"
                return "referral", (text(child), names, glue), attempt
        if soa or attempt.authoritative:
            out.status = meaning.status = Status.NODATA
            attempt.kind, attempt.status = "nodata", str(Status.NODATA)
            attempt.summary = f"{meaning.final_name} exists, no {qtype} record"
            return "done", None, attempt
        attempt.kind, attempt.status = "lame", str(Status.LAME)
        attempt.summary = "server is not authoritative for this zone (lame delegation)"
        return "retry", None, attempt


def unattempted_stage(kind: str, zone: str, reason: str) -> Stage:
    """Placeholder for a stage to which no packet was sent."""
    return Stage(id=f"skipped-{kind}", kind=kind, title=STAGE_TITLES.get(kind, "Recursive DNS Resolver"),
                 state=str(StageState.NOT_ATTEMPTED), zone=zone, attempted=False, note=reason)
