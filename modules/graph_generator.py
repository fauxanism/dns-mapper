"""Graphviz rendering of both diagram modes.

Input is an :class:`AnalysisResult`; nothing here performs DNS. User-controlled text is
only ever placed inside escaped HTML-like labels. Node identifiers are generated, and
Graphviz receives its input on stdin without a shell.
"""
from __future__ import annotations

import html
import logging
import shutil
import subprocess
import sys
from pathlib import Path

import graphviz

from .infrastructure import build_infrastructure_graph
from .result_model import AnalysisResult, ServerAttempt, Stage, StageState, Status

log = logging.getLogger("dnsmapper.graph")

MODES = ("architecture", "infrastructure")
FORMATS = {"svg": "image/svg+xml", "png": "image/png", "pdf": "application/pdf"}

FONT = "Helvetica"
# A bold face, not <B>: some Graphviz back ends measure <B> text as regular weight and clip it.
BOLD = "Helvetica-Bold"
INK, MUTED, PAPER = "#1f2933", "#52606d", "#f5f6f8"
# state -> (strong colour, tint)
PALETTE = {
    "success": ("#1b7f3b", "#e7f5eb"), "failure": ("#c62828", "#fdebeb"),
    "warning": ("#b86200", "#fff3e0"), "not_attempted": ("#7b8794", "#eceef1"),
    "infra": ("#1f5fa8", "#e8f1fb"),
}


class GraphvizUnavailable(RuntimeError):
    """Neither a system ``dot`` nor the bundled engine can be used."""


INSTALL_HELP = (
    "Graphviz was not found. Run 'pip install -r requirements.txt' to get the bundled engine, or install Graphviz: "
    "macOS 'brew install graphviz', Debian/Ubuntu 'sudo apt install graphviz', Windows 'winget install graphviz'."
)


# -- text helpers -------------------------------------------------------------------

def esc(value: object) -> str:
    """Escape text for a Graphviz HTML-like label and drop control characters."""
    clean = "".join(c if c.isprintable() else " " for c in str(value))
    return html.escape(clean, quote=True)


def wrap(value: str, width: int = 34, max_lines: int = 9, align: str = ' ALIGN="LEFT"') -> str:
    """Escape and break long names, preferring to break after dots, spaces and hyphens."""
    rest, lines = str(value), []
    while rest and len(lines) < max_lines:
        if len(rest) <= width:
            lines.append(rest)
            rest = ""
            break
        cut = max(rest.rfind(c, width // 3, width) for c in ". ,-:")
        cut = cut + 1 if cut > 0 else width
        lines.append(rest[:cut])
        rest = rest[cut:]
    if rest:
        lines[-1] += "…"
    return f"<BR{align}/>".join(esc(x) for x in lines)


def _card(title: str, state: str, status: str, rows: list[tuple[str, str]], *, header: str | None = None,
          failure_point: bool = False, seen: str = "") -> str:
    """White rectangular component with a coloured header and a status line."""
    strong, tint = PALETTE[state]
    head = PALETTE[header][0] if header else strong
    border, width = (PALETTE["failure"][0] if state == "failure" else strong, 4) if failure_point else (INK, 1)
    paper = tint if state == "not_attempted" else "white"
    parts = [f'<<TABLE BORDER="{width}" COLOR="{border}" CELLBORDER="0" CELLSPACING="0" CELLPADDING="5" '
             f'BGCOLOR="{paper}">']
    if failure_point:
        banner = "RESULT DETERMINED HERE" if state == "warning" else "FAILURE POINT"
        parts.append(f'<TR><TD COLSPAN="2" BGCOLOR="{border}"><FONT COLOR="white" POINT-SIZE="12">'
                     f'<FONT FACE="{BOLD}">▼ {banner} ▼</FONT></FONT></TD></TR>')
    parts.append(f'<TR><TD COLSPAN="2" BGCOLOR="{head}"><FONT COLOR="white" POINT-SIZE="14"><FONT FACE="{BOLD}">{esc(title)}</FONT>'
                 f'</FONT></TD></TR>')
    parts.append(f'<TR><TD COLSPAN="2" BGCOLOR="{tint}"><FONT COLOR="{strong}" POINT-SIZE="12"><FONT FACE="{BOLD}">{esc(status)}</FONT>'
                 f'</FONT></TD></TR>')
    for key, value in rows:
        if not value:
            continue
        parts.append(f'<TR><TD ALIGN="RIGHT" VALIGN="TOP"><FONT COLOR="{MUTED}" POINT-SIZE="11">{esc(key)}</FONT></TD>'
                     f'<TD ALIGN="LEFT" BALIGN="LEFT"><FONT COLOR="{INK}" POINT-SIZE="11">{wrap(value)}</FONT></TD></TR>')
    if seen:
        parts.append(f'<TR><TD COLSPAN="2"><FONT COLOR="{MUTED}" POINT-SIZE="10"><I>{esc(seen)}</I></FONT></TD></TR>')
    return "".join(parts) + "</TABLE>>"


def _edge_label(number: int | None, lines: list[str], colour: str) -> str:
    """Numbered edge annotation."""
    head = f'<FONT FACE="{BOLD}">{number}</FONT>  ' if number else ""
    body = "<BR/>".join(esc(x) if len(x) <= 42 else wrap(x, 42, 3, align="") for x in lines if x)
    return (f'<<TABLE BORDER="0" CELLBORDER="0" CELLPADDING="2"><TR><TD>'
            f'<FONT COLOR="{colour}" POINT-SIZE="11">{head}{body}</FONT></TD></TR></TABLE>>')


def _legend(rows: list[tuple[str, str, str]], swatches: list[tuple[str, str]], note: str) -> str:
    """Legend placed as the graph label, below the drawing."""
    out = [f'<<TABLE BORDER="1" COLOR="#9aa5b1" CELLBORDER="0" CELLSPACING="0" CELLPADDING="4" BGCOLOR="white">'
           f'<TR><TD COLSPAN="{len(swatches)}" ALIGN="LEFT"><FONT POINT-SIZE="12" COLOR="{INK}">'
           f'<FONT FACE="{BOLD}">Legend</FONT></FONT>'
           '</TD></TR><TR>']
    for colour, meaning in swatches:
        out.append(f'<TD BGCOLOR="{colour}"><FONT COLOR="white" POINT-SIZE="11">{esc(meaning)}</FONT></TD>')
    out.append("</TR>")
    for symbol, colour, meaning in rows:
        out.append(f'<TR><TD ALIGN="CENTER"><FONT COLOR="{colour}" POINT-SIZE="13"><FONT FACE="{BOLD}">{esc(symbol)}</FONT></FONT></TD>'
                   f'<TD COLSPAN="{len(swatches) - 1}" ALIGN="LEFT"><FONT COLOR="{INK}" POINT-SIZE="11">{esc(meaning)}'
                   '</FONT></TD></TR>')
    out.append(f'<TR><TD COLSPAN="{len(swatches)}" ALIGN="LEFT" BALIGN="LEFT"><FONT COLOR="{MUTED}" POINT-SIZE="10">'
               f'{wrap(note, 130, 4)}</FONT></TD></TR></TABLE>>')
    return "".join(out)


SWATCHES = [(PALETTE["success"][0], "Success"), (PALETTE["failure"][0], "Failure"),
            (PALETTE["warning"][0], "Warning / no data"), (PALETTE["not_attempted"][0], "Not attempted"),
            (PALETTE["infra"][0], "DNS infrastructure")]


def _canvas(name: str, title: str, subtitle: str, legend: str, **graph_attr: str):
    """Outer graph (legend at the bottom) and an inner cluster (title at the top)."""
    dot = graphviz.Digraph(name)
    dot.attr("graph", bgcolor=PAPER, fontname=FONT, label=legend, labelloc="b", labeljust="l", pad="0.35",
             rankdir="LR", nodesep="0.35", ranksep="0.75", compound="true", charset="UTF-8", **graph_attr)
    dot.attr("node", fontname=FONT, shape="plain", fontcolor=INK)
    dot.attr("edge", fontname=FONT, color=INK, penwidth="1.4", arrowsize="0.8")
    inner = graphviz.Digraph("cluster_main")
    inner.attr(style="solid", color=PAPER, labelloc="t", labeljust="l", margin="14",
               label=f'<<TABLE BORDER="0" CELLBORDER="0" CELLSPACING="0" CELLPADDING="4"><TR><TD ALIGN="LEFT" '
                     f'BALIGN="LEFT"><FONT POINT-SIZE="20" COLOR="{INK}"><FONT FACE="{BOLD}">{wrap(title, 90, 3)}</FONT></FONT></TD></TR>'
                     f'<TR><TD ALIGN="LEFT" BALIGN="LEFT"><FONT POINT-SIZE="12" COLOR="{MUTED}">'
                     f'{wrap(subtitle, 130, 3)}</FONT></TD></TR></TABLE>>')
    return dot, inner


# -- mode 1: resolution architecture ---------------------------------------------------

def _headline(result: AnalysisResult) -> str:
    code = f" (response code {result.response_code})" if result.response_code else ""
    return f"{result.query_type} query · result {result.resolution_status}{code} · {result.timestamp}"


def build_architecture(result: AnalysisResult) -> graphviz.Digraph:
    """DNS resolution architecture. Draws something meaningful for every outcome."""
    legend = _legend([
        ("- - ▶", INK, "Recursive exchange between client and resolver (query and response)"),
        ("── ▶", PALETTE["infra"][0], "Iterative query or response exchanged with one DNS server"),
        ("- -  ✗  · ·", PALETTE["failure"][0], "Interrupted: a query was sent but no response arrived"),
        ("· · · ▶", PALETTE["not_attempted"][0], "Conceptual relationship or stage not attempted: no packet was sent"),
        ("1, 2, 3", INK, "Order in which queries and responses were observed"),
    ], SWATCHES, "A recursive resolver's own upstream traffic cannot be seen from outside. DNS Mapper therefore repeats "
                 "the iterative steps itself; every numbered arrow is an exchange that this application made.")
    dot, g = _canvas("architecture", f"DNS Resolution Architecture: {result.display_name}", _headline(result), legend)
    if not result.validation.valid:
        _draw_invalid(g, result)
    else:
        _draw_resolution(g, result)
    dot.subgraph(g)
    return dot


def _dotted(g: graphviz.Digraph, a: str, b: str, label: str = "", **extra: str) -> None:
    grey = PALETTE["not_attempted"][0]
    if label:
        extra["label"] = _edge_label(None, [label], grey)
    g.edge(a, b, style="dotted", color=grey, **extra)


def _draw_invalid(g: graphviz.Digraph, result: AnalysisResult) -> None:
    check = result.stage("validation")
    g.node("input", _card("User Input", "success", "RECEIVED", [("value", result.validation.raw_input or "(empty)")],
                          header="infra"))
    g.node("check", _card("Domain Validation", "failure", "✗ REJECTED", [
        ("rule", result.validation.error_code), ("reason", result.validation.error)],
        failure_point=bool(check and check.is_failure_point)))
    g.node("final", _card("INVALID DOMAIN SYNTAX", "failure", "Processing stopped", [
        ("DNS queries", "none sent")]))
    red = PALETTE["failure"][0]
    g.edge("input", "check", label=_edge_label(1, ["syntax check (local)"], INK))
    g.edge("check", "final", color=red, label=_edge_label(2, ["rejected"], red))
    previous = "final"
    for i, stage in enumerate(s for s in result.observed_stages if not s.attempted):
        g.node(f"skip{i}", _unattempted_card(stage))
        _dotted(g, previous, f"skip{i}", "not attempted" if i == 0 else "")
        previous = f"skip{i}"


def _unattempted_card(stage: Stage) -> str:
    return _card(stage.title, "not_attempted", "NOT ATTEMPTED",
                 [("zone", stage.zone if stage.zone != "." else ". (root)"), ("why", stage.note)])


def _draw_resolution(g: graphviz.Digraph, result: AnalysisResult) -> None:
    resolver = result.stage("resolver")
    status = result.resolution_status
    outcome = "success" if result.succeeded else "warning" if status == Status.NODATA.value else "failure"

    # Client column: client, final response, resolved addresses.
    with g.subgraph() as column:
        column.attr(rank="same")
        column.node("client", _card("Client / Browser", "success", "✓ QUERY SENT" if resolver and resolver.attempted
                                    else "NO QUERY SENT", [
            ("asks for", f"{result.query_type} {result.domain}"), ("syntax", "valid"),
            ("unicode", result.validation.unicode_name if result.validation.unicode_name != result.domain else "")],
            header="infra", seen="observed"))
        rows = [("status", status), ("rcode", result.response_code or "none received"),
                ("name", result.final_name if result.final_name != result.domain else "")]
        if result.negative and status in {Status.NXDOMAIN.value, Status.NODATA.value}:
            neg = result.negative
            rows += [("from", neg.responder), ("SOA of", neg.soa_owner),
                     ("neg. TTL", f"{neg.negative_ttl} s" if neg.negative_ttl is not None else "not determinable"),
                     ("time", neg.observed_at)]
        column.node("response", _card("DNS Response", outcome,
                                      f"{'✓' if result.succeeded else '!' if outcome == 'warning' else '✗'} {status}", rows))
        if result.succeeded:
            values = [(f"TTL {r.ttl}", r.value) for r in result.answers[:6]]
            if len(result.answers) > 6:
                values.append(("", f"+{len(result.answers) - 6} more"))
            other = "AAAA" if result.query_type == "A" else "A" if result.query_type == "AAAA" else ""
            for record in (result.records[other].records[:3] if other and other in result.records else []):
                values.append((f"{other} TTL {record.ttl}", record.value))
            title = "Resolved IP Address" if result.query_type in {"A", "AAAA"} else f"{result.query_type} Records"
            column.node("ip", _card(title, "success", f"✓ {len(result.answers)} {result.query_type} record(s)", values))
        else:
            column.node("ip", _card("Resolved IP Address", "not_attempted", "UNAVAILABLE",
                                    [("why", f"resolution ended with {status}")]))
    strong = PALETTE[outcome][0]
    # With rankdir=LR Graphviz stacks a same-rank edge's head above its tail, so these are
    # declared bottom-up and drawn with dir=back to keep the client at the top.
    g.edge("response", "client", dir="back", color=strong, style="dashed")
    if result.succeeded:
        g.edge("ip", "response", dir="back", color=strong, style="dashed")
    else:
        _dotted(g, "ip", "response", dir="back")

    last = _draw_resolvers(g, result, resolver)
    _draw_trace(g, result, last)


def _status_line(server: ServerAttempt) -> tuple[str, str]:
    """(state, text) shown on a server card."""
    good = {"answer": "✓ ANSWER", "referral": "✓ REFERRAL", "cname": "✓ CNAME"}
    if server.kind in good:
        return "success", good[server.kind]
    if server.kind == "nodata":
        return "warning", "! NOERROR / NODATA"
    if not server.contacted:
        return "not_attempted", "NOT CONTACTED"
    if server.kind == "timeout":
        return "failure", "✗ TIMEOUT, no response"
    if server.kind == "lame":
        return "failure", "✗ LAME DELEGATION"
    if server.kind == "nxdomain":
        return "failure", "✗ NXDOMAIN"
    return "failure", f"✗ {server.rcode or server.status}"


def _exchange(g: graphviz.Digraph, a: str, b: str, server: ServerAttempt, *, recursive: bool) -> None:
    """Draw the query arrow and, only if one was received, the response arrow."""
    style = "dashed" if recursive else "solid"
    blue, red = PALETTE["infra"][0] if not recursive else INK, PALETTE["failure"][0]
    kind = "recursive query (RD=1)" if recursive else "iterative query (RD=0)"
    question = [kind, f"{server.qtype} {server.qname}"]
    if not server.response_number:
        # The line is physically interrupted: query, gap marked with a cross, silent server.
        gap = f"gap_{b}"
        g.node(gap, f'<<FONT COLOR="{red}" POINT-SIZE="30"><FONT FACE="{BOLD}">✗</FONT></FONT>>', shape="plaintext", width="0.3",
               height="0.3", margin="0")
        g.edge(gap, b, style="dotted", color=red, arrowhead="none", minlen="1")
        g.edge(a, gap, style="dashed", color=red, arrowhead="none", penwidth="2.2",
               label=_edge_label(server.query_number, question + [
                   f"✗ {server.summary or 'no response'}",
                   f"{server.attempts} attempt(s), timeout {server.timeout_s:g} s"], red))
        return
    g.edge(a, b, style=style, color=blue, label=_edge_label(server.query_number, question, blue))
    state, _ = _status_line(server)
    colour = PALETTE[state][0]
    what = "final response" if recursive else "response"
    detail = server.summary if server.summary != server.rcode else ""
    g.edge(a, b, dir="back", style=style, color=colour, label=_edge_label(
        server.response_number, [f"{what}: {server.rcode}", detail, f"{server.duration_ms:.0f} ms"], colour))


def _draw_resolvers(g: graphviz.Digraph, result: AnalysisResult, stage: Stage | None) -> str:
    """Resolver cards; returns the node from which the conceptual link leaves."""
    if stage is None or not stage.servers:
        g.node("resolver0", _card("Recursive DNS Resolver", "failure", "✗ NONE CONFIGURED",
                                  [("why", stage.note if stage else "unknown")], failure_point=True))
        _dotted(g, "client", "resolver0", "not attempted")
        return "resolver0"
    name = "resolver0"
    for i, server in enumerate(stage.servers):
        name = f"resolver{i}"
        final = i == len(stage.servers) - 1
        state, line = _status_line(server)
        if server.kind == "nxdomain":  # the resolver only relays the negative answer
            if not stage.is_failure_point:
                state, line = "warning", "! RELAYED NXDOMAIN"
        rows = [("address", server.server_ip), ("time", f"{server.duration_ms:.0f} ms" if server.response_number else ""),
                ("attempts", str(server.attempts))]
        if final:
            rows.append(("cache", "probable hit (TTL inference)" if result.cache_note.startswith("Probably") else ""))
            if result.resolution_status == Status.SERVFAIL.value:
                rows.append(("cause", result.dnssec.servfail_cause.split(" (")[0]))
        g.node(name, _card("Recursive DNS Resolver", state, line, rows, failure_point=final and stage.is_failure_point,
                           header="infra" if state != "failure" else None, seen="observed"))
        _exchange(g, "client", name, server, recursive=True)
    return name


def _draw_trace(g: graphviz.Digraph, result: AnalysisResult, resolver_node: str) -> None:
    """Hub-and-spoke iterative trace: every referral returns to the tracer."""
    stages = [s for s in result.observed_stages if s.kind in {"root", "tld", "intermediate", "authoritative"}]
    if not stages:
        return
    tstate = {"SUCCESS": "success", "NODATA": "warning"}.get(result.trace_status, "failure")
    g.node("tracer", _card("Iterative Resolver", tstate, f"trace result: {result.trace_status}", [
        ("run by", "DNS Mapper"), ("role", "performs the steps a resolver performs when nothing is cached")],
        header="infra", seen="observed: DNS Mapper's own queries"))
    _dotted(g, resolver_node, "tracer", "conceptual: same procedure")

    previous = None
    order = graphviz.Digraph()
    order.attr(rank="same")
    for i, stage in enumerate(stages):
        cards = stage.servers if stage.attempted else [None]
        for j, server in enumerate(cards):
            node = f"s{i}_{j}"
            if server is None:
                g.node(node, _unattempted_card(stage))
                _dotted(g, "tracer", node, "not attempted")
            else:
                state, line = _status_line(server)
                last = j == len(cards) - 1
                rows = [("zone", stage.zone if stage.zone != "." else ". (root)"), ("server", server.server_name),
                        ("address", server.server_ip), ("asked", f"{server.qtype} {server.qname}"),
                        ("result", server.summary),
                        ("AA flag", ("yes" if server.authoritative else "no") if server.response_number else ""),
                        ("address via", server.address_source if "resolver" in server.address_source else "")]
                g.node(node, _card(stage.title, state, line, rows, header="infra" if state == "success" else None,
                                   failure_point=stage.is_failure_point and last, seen="observed"))
                if server.contacted:
                    _exchange(g, "tracer", node, server, recursive=False)
                else:
                    _dotted(g, "tracer", node, "not contacted")
            order.node(node)
            if previous:
                order.edge(node, previous, style="invis")  # reversed: first stage on top
            previous = node
    g.subgraph(order)


# -- mode 2: infrastructure map ----------------------------------------------------------

SHAPES = {  # kind -> (shape, outline, fill)
    "domain": ("box", INK, "#ffffff"), "zone": ("box", "#1f5fa8", "#e8f1fb"),
    "cname": ("parallelogram", "#6b3fa0", "#f1eafa"), "ip": ("ellipse", "#1b7f3b", "#e7f5eb"),
    "ns": ("box3d", "#1f5fa8", "#e8f1fb"), "mx": ("tab", "#8a5a00", "#fbf3df"),
    "asn": ("hexagon", "#0f6e78", "#e2f4f5"), "dnssec": ("note", "#7b8794", "#ffffff"),
    "subdomain": ("box", "#1b7f3b", "#ffffff"), "unverified": ("box", "#7b8794", "#eceef1"),
    "failure": ("octagon", "#c62828", "#fdebeb"), "unavailable": ("box", "#7b8794", "#eceef1"),
}


def build_infrastructure(result: AnalysisResult) -> graphviz.Digraph:
    """Domain infrastructure map drawn from the NetworkX relationship model."""
    legend = _legend([
        ("▭", INK, "Rectangle: domain, zone or subdomain. A dashed grey outline marks an unverified name"),
        ("◯", "#1b7f3b", "Ellipse: IP address from A/AAAA records"),
        ("❒", "#1f5fa8", "3-D box: authoritative nameserver"),
        ("⬡", "#0f6e78", "Hexagon: autonomous system (third-party data, not DNS)"),
        ("▱", "#6b3fa0", "Slanted box: CNAME target.  Tab shape: mail server.  Folded note: DNSSEC"),
    ], SWATCHES, "Only observed relationships are drawn. An address may be shared by many sites (CDN, cloud or hosting), "
                 "so an autonomous system shown here is the network operator, not necessarily the website owner.")
    dot, g = _canvas("infrastructure", f"Domain Infrastructure Map: {result.display_name}", _headline(result), legend)
    model = build_infrastructure_graph(result)
    ids = {key: f"n{i}" for i, key in enumerate(model.nodes)}
    for key, data in model.nodes(data=True):
        shape, outline, fill = SHAPES[data["kind"]]
        state = data["state"]
        style, width = "filled", "1.4"
        if state in {"failure", "warning"} or (data["kind"] in {"domain", "dnssec"} and state == "success"):
            outline, fill = PALETTE[state]
            width = "2.4"
        elif state == "not_attempted":
            outline, fill = PALETTE[state]
            style = "filled,dashed"
        colour = outline if state in {"failure", "warning"} else MUTED
        size = 16 if data["kind"] == "domain" else 12
        title = wrap(data["title"], 32, align="")
        label = f'<<FONT POINT-SIZE="{size}" COLOR="{INK}"><FONT FACE="{BOLD}">{title}</FONT></FONT>'
        for line in data["lines"]:
            if line:
                label += (f'<BR/><FONT POINT-SIZE="10" COLOR="{colour}">'
                          + wrap(line, 38, 3, align="") + "</FONT>")
        g.node(ids[key], label + ">", shape=shape, style=style, color=outline, fillcolor=fill, penwidth=width,
               margin="0.18,0.10")
    for a, b, data in model.edges(data=True):
        state = data.get("state") or model.nodes[b]["state"]
        colour = PALETTE[state][0] if state != "success" else INK
        g.edge(ids[a], ids[b], label=_edge_label(None, [data["label"]], colour), color=colour,
               style={"failure": "dashed", "not_attempted": "dotted"}.get(state, "solid"))
    dot.subgraph(g)
    return dot


# -- rendering -------------------------------------------------------------------------

def engine() -> str:
    """Which engine will be used: 'system', 'bundled' or '' (none)."""
    if shutil.which("dot"):
        return "system"
    try:
        import pygraphviz  # noqa: F401
    except ImportError:
        return ""
    return "bundled"


def render(result: AnalysisResult, mode: str, fmt: str, timeout: float = 40.0) -> bytes:
    """Render one diagram. Raises :class:`GraphvizUnavailable` or ``RuntimeError``."""
    if mode not in MODES or fmt not in FORMATS:
        raise ValueError("unknown diagram mode or format")
    dot = build_architecture(result) if mode == "architecture" else build_infrastructure(result)
    if fmt == "png":
        dot.attr("graph", dpi="130")
    kind = engine()
    if kind == "system":
        command = [shutil.which("dot"), f"-T{fmt}"]
    elif kind == "bundled":
        # A separate process gives a real timeout and keeps the non-thread-safe C library out of Flask.
        command = [sys.executable, str(Path(__file__).with_name("render_worker.py")), fmt]
    else:
        raise GraphvizUnavailable(INSTALL_HELP)
    try:
        done = subprocess.run(command, input=dot.source.encode("utf-8"), capture_output=True,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Graphviz did not finish within {timeout:g} s") from exc
    if done.returncode != 0 or not done.stdout:
        raise RuntimeError("Graphviz failed: " + done.stderr.decode("utf-8", "replace")[-400:])
    if done.stderr:
        log.debug("graphviz: %s", done.stderr.decode("utf-8", "replace")[-400:])
    return done.stdout
