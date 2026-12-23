"""Diagram content and rendering for successful and failed analyses."""
import dns.rcode
import pytest

from modules import graph_generator as gg
from tests.conftest import AUTH1, AUTH2, RESOLVER


def _timeout(net):
    net.behaviour[RESOLVER] = "timeout"


def _refused(net):
    net.behaviour[RESOLVER] = dns.rcode.REFUSED


def _servfail(net):
    net.behaviour[RESOLVER] = dns.rcode.SERVFAIL


def _dead_auth(net):
    net.behaviour.update({AUTH1: "timeout", AUTH2: "timeout"})
    net.resolver_rcode["example.test"] = dns.rcode.SERVFAIL


def _offline(net):
    net.behaviour.update({ip: "unreachable" for ip in (*net.zones, RESOLVER)})


SCENARIOS = {
    "success": ("example.test", "A", None, "SUCCESS"), "nxdomain": ("missing.test", "A", None, "NXDOMAIN"),
    "nodata": ("example.test", "CAA", None, "NODATA"), "servfail": ("example.test", "A", _servfail, "SERVFAIL"),
    "timeout": ("example.test", "A", _timeout, "TIMEOUT"), "refused": ("example.test", "A", _refused, "REFUSED"),
    "invalid": ("invalid_domain!.com", "A", None, "INVALID DOMAIN SYNTAX"), "empty": ("", "A", None, "EMPTY"),
    "dead-auth": ("example.test", "A", _dead_auth, "TIMEOUT"), "offline": ("example.test", "A", _offline, "NETWORK_ERROR"),
    "loop": ("loop1.example.test", "A", None, "CNAME_LOOP"),
}


@pytest.fixture(params=SCENARIOS)
def scenario(request, run, net):
    domain, qtype, setup, expected = SCENARIOS[request.param]
    if setup:
        setup(net)
    return request.param, run(domain, qtype), expected


def test_every_scenario_draws_a_meaningful_diagram(scenario):
    name, result, expected = scenario
    source = gg.build_architecture(result).source
    assert expected in source and "Legend" in source
    if name != "success":
        marker = "RESULT DETERMINED HERE" if name == "nodata" else "FAILURE POINT"
        assert source.count(f"▼ {marker} ▼") == 1
    if name in {"nxdomain", "invalid", "offline"}:
        assert "NOT ATTEMPTED" in source
    if name in {"timeout", "dead-auth"}:
        assert "gap_" in source and "no response" in source
    svg = gg.render(result, "architecture", "svg")
    assert svg.count(b'class="node"') >= 3
    assert gg.render(result, "infrastructure", "svg").count(b'class="node"') >= 2


@pytest.mark.parametrize("fmt,magic", [("png", b"\x89PNG"), ("svg", b"<?xml"), ("pdf", b"%PDF")])
@pytest.mark.parametrize("mode", gg.MODES)
def test_formats_for_failed_analysis(run, mode, fmt, magic):
    assert gg.render(run("missing.test"), mode, fmt).startswith(magic)


def test_labels_are_escaped():
    assert gg.esc('<B>"&\x00') == "&lt;B&gt;&quot;&amp; "
    assert "<script" not in gg.wrap("<script>" * 20)


def test_hostile_input_cannot_inject_dot(run):
    result = run('x"];evil[label="<TABLE>')
    svg = gg.render(result, "architecture", "svg")
    assert b"<title>evil</title>" not in svg


def test_long_names_and_large_maps(run, net):
    long_name = ".".join(["a" * 60] * 3) + ".example.test"
    net.example.records[(long_name, "A")] = [f"93.184.215.{i}" for i in range(1, 60)]
    svg = gg.render(run(long_name), "infrastructure", "svg")
    assert b"+53 more A records" in svg


def test_rejects_unknown_format(run):
    with pytest.raises(ValueError):
        gg.render(run(""), "architecture", "svg; rm -rf /")


def test_missing_engine_is_explained(run, monkeypatch):
    monkeypatch.setattr(gg, "engine", lambda: "")
    with pytest.raises(gg.GraphvizUnavailable, match="brew install graphviz"):
        gg.render(run(""), "architecture", "svg")
