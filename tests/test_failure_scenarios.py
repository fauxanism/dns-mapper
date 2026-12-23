"""Failure scenarios B-H, using the fake hierarchy and real sockets on localhost."""
import socket
import threading

import dns.message
import dns.query
import dns.rcode
import dns.rrset
import pytest

from modules.analyzer import DomainAnalyzer, Options
from modules.config import Settings
from tests.conftest import AUTH1, AUTH2, RESOLVER, TLD


def failure(result):
    points = [s for s in result.observed_stages if s.is_failure_point]
    assert len(points) == 1, "exactly one failure point"
    return points[0]


def test_invalid_syntax_sends_nothing(run, net):
    r = run("invalid_domain!.com")
    assert r.resolution_status == "INVALID_SYNTAX" and net.sent == [] and r.query_log == []
    assert failure(r).kind == "validation"
    assert [s.attempted for s in r.observed_stages] == [True, False, False, False, False]


def test_nxdomain_at_tld_leaves_authoritative_unattempted(run):
    r = run("missing.test")
    assert r.resolution_status == r.response_code == "NXDOMAIN"
    assert failure(r).kind == "tld"
    assert r.stage("authoritative").attempted is False
    assert r.negative.soa_owner == "test" and r.negative.negative_ttl == 300 and r.negative.responder_ip == TLD


def test_nxdomain_at_authoritative_and_at_root(run):
    assert failure(run("nope.example.test")).kind == "authoritative"
    r = run("host.nosuchtld")
    assert failure(r).kind == "root" and not r.stage("tld").attempted


def test_nodata_is_a_warning_and_distinct(run):
    r = run("example.test", "CAA")
    assert r.resolution_status == "NODATA" and r.response_code == "NOERROR"
    stage = failure(r)
    assert stage.kind == "authoritative" and stage.state == "warning"
    assert "different from NXDOMAIN" in r.diagnostic.explanation
    assert r.records["A"].status == "SUCCESS"


def test_servfail_with_unknown_cause(run, net):
    net.behaviour[RESOLVER] = dns.rcode.SERVFAIL
    r = run("example.test")
    assert r.resolution_status == "SERVFAIL" and failure(r).kind == "resolver"
    assert r.dnssec.servfail_cause.startswith("UNKNOWN")


def test_servfail_from_dnssec_needs_evidence(run, net):
    anchors = net.sign_all()
    net.example.sign()  # breaks the chain of trust
    net.resolver_rcode["example.test"] = dns.rcode.SERVFAIL
    r = run("example.test", trust_anchors=anchors)
    assert r.dnssec.servfail_cause.startswith("ESTABLISHED")
    net.behaviour.clear()


def test_servfail_that_disappears_with_cd_is_only_suspected(run, net):
    anchors = net.sign_all()
    net.resolver_rcode["example.test"] = dns.rcode.SERVFAIL
    assert run("example.test", trust_anchors=anchors).dnssec.servfail_cause.startswith("SUSPECTED")


def test_compact_denial_is_not_reported_as_an_existing_name(run, net):
    """RFC 9824: NOERROR plus an NSEC with NXNAME means the name does not exist."""
    original = net.example.answer

    def compact(query):
        reply = original(query)
        if reply.rcode() == dns.rcode.NXDOMAIN:
            reply.set_rcode(dns.rcode.NOERROR)
            name = query.question[0].name
            reply.authority.append(dns.rrset.from_text(name, 300, "IN", "NSEC", f"\\000.{name} RRSIG NSEC TYPE128"))
        return reply
    net.example.answer = compact
    r = run("nope.example.test")
    assert r.trace_status == "NXDOMAIN" and failure(r).kind == "authoritative"
    assert failure(r).servers[0].rcode == "NOERROR", "the real response code is preserved"
    assert "does not exist" in r.diagnostic.headline


def test_servfail_caused_by_dead_nameservers_is_located_there(run, net):
    net.behaviour.update({AUTH1: "timeout", AUTH2: "timeout"})
    net.resolver_rcode["example.test"] = dns.rcode.SERVFAIL
    r = run("example.test")
    assert r.resolution_status == "SERVFAIL" and r.trace_status == "TIMEOUT"
    assert failure(r).kind == "authoritative"


def test_resolver_timeout(run, net):
    net.behaviour[RESOLVER] = "timeout"
    r = run("example.test")
    server = failure(r).servers[0]
    assert r.resolution_status == "TIMEOUT" and r.response_code == ""
    assert server.attempts == 2 and server.response_number == 0
    assert r.records["A"].records and "authoritative" in r.records["A"].source, "partial results still shown"


def test_refused(run, net):
    net.behaviour[RESOLVER] = dns.rcode.REFUSED
    r = run("example.test")
    assert r.resolution_status == r.response_code == "REFUSED" and failure(r).kind == "resolver"


def test_authoritative_unreachable_but_alternative_works(run, net):
    net.behaviour[AUTH1] = "timeout"
    r = run("example.test")
    stage = r.stage("authoritative")
    assert r.succeeded and stage.state == "warning"
    assert [s.kind for s in stage.servers] == ["timeout", "answer"]
    assert any("another nameserver did" in w for w in r.warnings)


def test_whole_network_down(run, net):
    net.behaviour.update({ip: "unreachable" for ip in (*net.zones, RESOLVER)})
    r = run("example.test")
    assert r.resolution_status == "NETWORK_ERROR" and "unreachable" in r.diagnostic.explanation
    assert not r.stage("tld").attempted


def test_cname_loop_dangling_and_depth(run):
    r = run("loop1.example.test")
    assert r.resolution_status == "CNAME_LOOP" and r.cname_chain[-1].status == "CNAME_LOOP"
    r = run("dangling.example.test")
    assert r.resolution_status == "NXDOMAIN" and r.final_name == "gone.example.test"
    assert "dangling" in r.diagnostic.explanation and r.cname_chain[-1].status == "NXDOMAIN"
    assert run("www.example.test", max_cname_depth=1).cname_chain[-1].status == "CNAME_DEPTH"


def test_private_nameserver_is_never_contacted(run, net):
    net.tld.children["example.test"] = [("ns1.example.test", "127.0.0.1")]
    r = run("example.test")
    assert "127.0.0.1" not in {ip for ip, _, _ in net.sent}
    assert r.stage("authoritative").servers[0].contacted is False


def test_dns_interception_is_flagged(run, net):
    net.root.records[("example.test", "A")] = ["93.184.215.14"]
    net.root.children.clear()
    assert any("intercepting" in w for w in run("example.test").warnings)


# -- controlled servers on real UDP sockets ----------------------------------------------

@pytest.fixture
def udp_server():
    """Starts a localhost DNS server that always returns one rcode, or stays silent."""
    sockets = []

    def start(rcode):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        sockets.append(sock)

        def serve():
            while True:
                try:
                    data, peer = sock.recvfrom(4096)
                except OSError:
                    return
                if rcode is not None:
                    reply = dns.message.make_response(dns.message.from_wire(data))
                    reply.set_rcode(rcode)
                    sock.sendto(reply.to_wire(), peer)
        threading.Thread(target=serve, daemon=True).start()
        port = sock.getsockname()[1]
        return lambda q, ip, timeout: dns.query.udp_with_fallback(q, "127.0.0.1", timeout=timeout, port=port)
    yield start
    for sock in sockets:
        sock.close()


@pytest.mark.parametrize("rcode,expected", [
    (dns.rcode.SERVFAIL, "SERVFAIL"), (dns.rcode.REFUSED, "REFUSED"), (None, "TIMEOUT")])
def test_real_socket_failures(udp_server, rcode, expected):
    settings = Settings(resolvers=("9.9.9.9",), root_hints=(("a", "198.41.0.4"),), dns_timeout=0.2)
    r = DomainAnalyzer(settings, udp_server(rcode)).analyze("example.com", Options())
    assert r.resolution_status == expected
    assert failure(r).kind in {"resolver", "root"}
