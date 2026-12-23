"""Turns observations into a failure stage and a plain-language explanation."""
from __future__ import annotations

from .dns_resolver import QueryOutcome, TraceResult, ede_name
from .result_model import AnalysisResult, ConceptualStage, Diagnostic, Stage, StageState, Status

EMPTY_ANSWERS = {Status.NXDOMAIN, Status.NODATA}


def set_failure_stage(result: AnalysisResult, trace: TraceResult) -> None:
    """Mark exactly one stage as the failure point (none on success).

    The client's result comes from the resolver. If the independent trace failed the same
    way, the failure is located at the zone where the trace saw it. If the trace did not
    reproduce it, the resolver is where the failure was observed, and that is what is shown.
    """
    status = Status(result.resolution_status)
    if status is Status.SUCCESS:
        return
    chosen: Stage | None = None
    if status is Status.INVALID_SYNTAX:
        chosen = result.stage("validation")
    else:
        # With compact denial the resolver may relay NOERROR for a name that does not exist.
        same_kind = trace.status is status or (status is Status.NODATA and uses_compact_denial(trace))
        upstream = status is Status.SERVFAIL and trace.status not in EMPTY_ANSWERS | {Status.SUCCESS}
        looped = trace.status in {Status.CNAME_LOOP, Status.CNAME_DEPTH} and status is not Status.NXDOMAIN
        client_side = status in {Status.TIMEOUT, Status.NETWORK_ERROR, Status.REFUSED, Status.NO_RECURSION}
        if trace.failure_stage and not client_side and (same_kind or upstream or looped):
            chosen = next((s for s in result.observed_stages if s.id == trace.failure_stage), None)
        chosen = chosen or result.stage("resolver")
    if chosen is None:
        return
    chosen.is_failure_point = True
    if chosen.state == StageState.SUCCESS.value:
        chosen.state = str(StageState.WARNING if status is Status.NODATA else StageState.FAILURE)
    result.failure_stage = chosen.id
    result.failure_stage_title = chosen.title + (f" ({chosen.zone})" if chosen.zone else "")


def uses_compact_denial(trace: TraceResult) -> bool:
    """The authoritative server denied the name through NXNAME while returning NOERROR."""
    return bool(trace.outcome and trace.outcome.meaning and trace.outcome.meaning.compact_denial)


def explain(result: AnalysisResult, trace: TraceResult, primary: list[QueryOutcome]) -> Diagnostic:
    """Compose the diagnostic panel."""
    d = Diagnostic()
    status = Status(result.resolution_status)
    name, qtype = result.domain, result.query_type
    last = primary[-1] if primary else None
    where = result.failure_stage_title

    if status is Status.INVALID_SYNTAX:
        d.headline = "Invalid domain syntax"
        d.explanation = (f"{result.validation.error} Processing stopped at local validation, "
                         "so no DNS query was sent.")
        d.suggestions = ["Check the spelling. Example of a valid name: www.example.com"]
        return d

    if status is Status.SUCCESS:
        d.headline = f"{name} resolved successfully"
        d.explanation = f"The recursive resolver returned {len(result.answers)} {qtype} record(s)"
        d.explanation += f" for {result.final_name}, reached through CNAME." if result.final_name != name else "."
    elif status is Status.NXDOMAIN:
        target = result.final_name
        d.headline = f"NXDOMAIN: {target} does not exist"
        if target != name:
            d.explanation = (f"{name} exists and is a CNAME, but the name it points to ({target}) does not exist. "
                             "This is a dangling CNAME.")
        else:
            d.explanation = f"DNS answered authoritatively that no records of any type exist for {name}."
        if trace.status is Status.NXDOMAIN:
            d.explanation += f" The negative answer originated at: {where}."
        else:
            d.explanation += (f" The independent trace did not reproduce this (it ended with {trace.status}), "
                              "so the resolver may be filtering, or using different or older data.")
        d.suggestions = ["Check the spelling.", "If the domain is new, its registration or delegation may be missing."]
    elif status is Status.NODATA and uses_compact_denial(trace):
        d.headline = f"NOERROR with no data, but {result.final_name} does not exist"
        d.explanation = ("The resolver returned NOERROR with an empty answer, which normally means the name exists. "
                         "However, the authoritative server marked the name as nonexistent with NXNAME (compact denial "
                         "of existence, RFC 9824). Treat this as NXDOMAIN.")
        d.suggestions = ["Check the spelling."]
    elif status is Status.NODATA:
        d.headline = f"NODATA: {result.final_name} exists but has no {qtype} record"
        d.explanation = (f"The response code was NOERROR with an empty answer. The name is valid, but no {qtype} "
                         "record is published. This is different from NXDOMAIN, where the name itself is missing.")
        present = [t for t, rs in result.records.items() if rs.records and t not in {"RRSIG", "NSEC", "NSEC3"}]
        if present:
            d.evidence.append(f"Other record types that do exist: {', '.join(present)}")
        d.suggestions = ["Query a different record type."]
    elif status is Status.SERVFAIL:
        d.headline = "SERVFAIL: the resolver could not complete the lookup"
        d.explanation = result.dnssec.servfail_cause or "UNKNOWN: the underlying cause was not reported."
        if trace.status not in EMPTY_ANSWERS | {Status.SUCCESS}:
            d.explanation += f" The independent trace also failed ({trace.status}) at: {where}."
        d.suggestions = ["If this is your domain, check that its nameservers respond and its DS and DNSKEY match."]
    elif status is Status.TIMEOUT:
        servers = ", ".join(o.server_ip for o in primary)
        tries = sum(o.attempts for o in primary)
        d.headline = "Timeout: no response from the recursive resolver"
        d.explanation = (f"{tries} attempt(s) were sent to {servers}, each with a "
                         f"{last.timeout_s if last else 0:g} s timeout. No response was received. "
                         "This says nothing about whether the domain exists.")
        d.suggestions = ["Check your network connection.", "Try another resolver, such as 1.1.1.1 or 9.9.9.9."]
    elif status is Status.REFUSED:
        d.headline = "REFUSED: the DNS server rejected the request"
        d.explanation = (f"{last.server_ip if last else 'The server'} is reachable but declined to answer, usually "
                         "because of an access policy or because it does not offer recursion to this client.")
        d.suggestions = ["Use a resolver that accepts queries from your network."]
    elif status is Status.NO_RECURSION:
        d.headline = "The selected server does not perform recursion"
        d.explanation = (f"{last.server_ip if last else 'The server'} returned a referral instead of an answer. "
                         "It is an authoritative server, not a recursive resolver.")
        d.suggestions = ["Choose a recursive resolver."]
    elif status is Status.NETWORK_ERROR:
        d.headline = "Network error: the query could not be sent"
        d.explanation = f"The operating system reported: {last.error if last else 'no resolver is configured'}."
        d.suggestions = ["Check your network connection."]
    elif status in {Status.CNAME_LOOP, Status.CNAME_DEPTH}:
        d.headline = "CNAME loop" if status is Status.CNAME_LOOP else "CNAME chain is too long"
        d.explanation = " → ".join(h.hostname for h in result.cname_chain) or "The aliases never reach an address."
        d.suggestions = ["Point the last alias at a name that has an A or AAAA record."]
    else:
        d.headline = f"DNS error: {result.response_code or status}"
        d.explanation = (last.error if last and last.error
                         else f"The server returned response code {result.response_code}.")

    for out in primary:
        shown = out.rcode if out.responded else f"{out.status} ({out.error})"
        d.evidence.append(f"Resolver {out.server_ip}: {shown} in {out.duration_ms:.0f} ms, {out.attempts} attempt(s)")
        for code, note in out.ede:
            d.evidence.append(f"Extended DNS Error {code} ({ede_name(code)})" + (f": {note}" if note else ""))
    d.evidence.append(f"Independent iterative trace: {trace.status}")
    if result.negative and result.negative.negative_ttl is not None:
        d.evidence.append(f"Negative answer may be cached for {result.negative.negative_ttl} s "
                          f"(SOA of {result.negative.soa_owner})")
    if status in {Status.TIMEOUT, Status.REFUSED, Status.NETWORK_ERROR, Status.NO_RECURSION} and \
            trace.status in {Status.SUCCESS} | EMPTY_ANSWERS:
        d.explanation += (" DNS Mapper's own trace did reach the authoritative servers "
                          f"({trace.status}), so the problem lies with the resolver, not the domain.")
    return d


def compare_views(result: AnalysisResult, trace: TraceResult) -> None:
    """Report disagreements and cache evidence without over-claiming."""
    if trace.intercepted:
        result.warnings.append(
            "A 'root server' behaved like a recursive resolver. Something on this network is probably "
            "intercepting DNS traffic, so the iterative trace may not show the real servers.")
    status = Status(result.resolution_status)
    decisive = {Status.SUCCESS, Status.NXDOMAIN, Status.NODATA}
    if status in decisive and trace.status in decisive and status is not trace.status \
            and not (status is Status.NODATA and uses_compact_denial(trace)):
        result.warnings.append(
            f"The resolver returned {status} but the authoritative servers returned {trace.status}. Possible reasons "
            "include filtering by the resolver, outdated cache, or location-dependent answers.")
    for stage in trace.stages:
        failed = [s for s in stage.servers if s.kind in {"timeout", "error", "lame", "skipped"}]
        if failed and len(failed) < len(stage.servers):
            names = ", ".join(f"{s.server_name} ({s.status})" for s in failed)
            result.warnings.append(f"{stage.zone}: {names} did not give a usable response, "
                                   "but another nameserver did.")
    meaning = trace.outcome.meaning if trace.outcome else None
    if status is Status.SUCCESS and trace.status is Status.SUCCESS and result.answers and meaning and meaning.rrset:
        ours, theirs = result.answers[0].ttl, meaning.rrset.ttl
        if ours < theirs:
            result.cache_note = (f"Probably served from the resolver's cache (inferred: TTL {ours} is below the "
                                 f"authoritative TTL {theirs}).")
        else:
            result.cache_note = "Cache use could not be determined from the TTL."


def conceptual_stages(result: AnalysisResult) -> list[ConceptualStage]:
    """The textbook sequence, each step annotated with the evidence available."""
    if not result.validation.valid:
        return [ConceptualStage(1, "User input", "Domain validation", "Check the name's syntax locally.",
                                "Observed: rejected, so no later step took place.")]
    kinds = {s.kind for s in result.observed_stages if s.attempted}

    def seen(kind: str) -> str:
        return ("Repeated and observed by DNS Mapper's own trace; the resolver's own traffic is not visible."
                if kind in kinds else "Not observed: this level was not contacted.")
    resolver = result.stage("resolver")
    answered = bool(resolver and any(s.response_number for s in resolver.servers))
    return [
        ConceptualStage(1, "Client", "Recursive resolver", "Recursive query: 'give me the final answer'.", "Observed."),
        ConceptualStage(2, "Recursive resolver", "Root servers", "Iterative query, if nothing is cached. "
                        "The root returns a referral to the TLD servers.", seen("root")),
        ConceptualStage(3, "Recursive resolver", "TLD servers", "Iterative query. The TLD returns a referral to "
                        "the domain's nameservers.", seen("tld")),
        ConceptualStage(4, "Recursive resolver", "Authoritative servers", "Iterative query. The authoritative server "
                        "returns the answer.", seen("authoritative")),
        ConceptualStage(5, "Recursive resolver", "Client", "Final response, which the resolver also caches.",
                        "Observed." if answered else "Did not happen: no response was received."),
    ]
