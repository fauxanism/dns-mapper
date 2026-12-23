"""Successful resolution, records, CNAMEs, delegation, DNSSEC and logging."""
import json

import dns.rcode

from modules.dns_records import ALL_TYPES
from modules.infrastructure import build_infrastructure_graph
from modules.subdomains import discover_subdomains
from tests.conftest import AUTH1, RESOLVER, ROOT, TLD


def test_success_records_and_stages(run):
    r = run("example.test")
    assert r.resolution_status == "SUCCESS" and r.response_code == "NOERROR" and not r.failure_stage
    assert [s.kind for s in r.observed_stages] == ["validation", "resolver", "root", "tld", "authoritative"]
    assert r.records["A"].records[0].value == "93.184.215.14" and r.records["A"].records[0].ttl == 300
    assert r.records["MX"].status == "SUCCESS"
    assert set(r.records) == set(ALL_TYPES)
    assert r.records["TXT"].records[0].value == "v=spf1 -all<script>alert(1)</script>"
    assert r.ip_info[0].asn == "64500"


def test_missing_type_is_nodata_not_nxdomain(run):
    r = run("example.test")
    assert r.records["CAA"].status == "NODATA" and r.records["CAA"].rcode == "NOERROR"


def test_client_never_contacts_infrastructure_directly(run, net):
    r = run("example.test")
    recursive = [q for q in r.query_log if q.purpose == "recursive"]
    trace = [q for q in r.query_log if q.purpose == "trace"]
    assert {q.server_ip for q in recursive} == {RESOLVER} and all(q.recursion_desired for q in recursive)
    assert [q.server_ip for q in trace] == [ROOT, TLD, AUTH1] and not any(q.recursion_desired for q in trace)
    assert len(r.query_log) == len(net.sent), "every packet is logged, and nothing else is"


def test_exchanges_are_numbered_in_order(run):
    r = run("example.test")
    numbers = [n for s in r.observed_stages for a in s.servers for n in (a.query_number, a.response_number)]
    assert numbers == list(range(1, 9))


def test_cname_chain(run):
    r = run("www.example.test")
    assert [h.hostname for h in r.cname_chain] == ["www.example.test", "edge.example.test"]
    assert r.cname_chain[-1].ips == ["93.184.215.30"] and r.final_name == "edge.example.test"


def test_delegation_matches_and_mismatch_is_reported(run, net):
    assert run("example.test").delegation.consistent is True
    net.example.records[("example.test", "NS")] = ["ns1.example.test.", "ns3.example.test."]
    d = run("example.test").delegation
    assert d.consistent is False
    assert d.only_in_parent == ["ns2.example.test"] and d.only_in_child == ["ns3.example.test"]


def test_dnssec_unsigned_zone(run):
    s = run("example.test").dnssec
    assert s.configured == "no" and s.validation != "succeeded"


def test_dnssec_validates_real_signatures(run, net):
    anchors = net.sign_all()
    s = run("example.test", trust_anchors=anchors).dnssec
    assert s.validation == "succeeded", s.summary
    assert [(c.zone, c.state) for c in s.chain][:3] == [(".", "secure"), ("test", "secure"), ("example.test", "secure")]
    assert s.ds and s.dnskey and s.rrsig


def test_dnskey_and_ds_alone_do_not_count_as_validated(run, net):
    anchors = net.sign_all()
    net.example.sign()  # new key: the DS at the parent no longer matches
    s = run("example.test", trust_anchors=anchors).dnssec
    assert s.configured == "yes" and s.validation == "failed"


def test_dnskey_without_ds_is_partial(run, net):
    anchors = net.sign_all()
    net.tld.ds.clear()
    s = run("example.test", trust_anchors=anchors).dnssec
    assert s.configured == "partial" and s.validation == "not_applicable"


def test_json_report_round_trips(run):
    data = json.loads(json.dumps(run("example.test").to_dict()))
    assert data["successful_records"] and data["query_log"] and data["conceptual_stages"]


def test_ip_lookup_failure_keeps_partial_results(net):
    from modules.analyzer import DomainAnalyzer, Options
    from modules.config import Settings

    class HTTPRateLimitError(Exception):
        pass

    def limited(ip, timeout):
        raise HTTPRateLimitError
    settings = Settings(resolvers=(RESOLVER,), root_hints=(("a", ROOT),), trust_anchors=())
    r = DomainAnalyzer(settings, net, limited).analyze("example.test", Options())
    assert r.succeeded and r.ip_info[0].intel_status == "rate limited"


def test_subdomains_keep_their_origin(run, net):
    from modules.config import Settings
    from modules.dns_resolver import DNSClient, RecursiveResolver
    from modules.query_logger import QueryLogger
    result, settings = run("example.test"), Settings()
    resolver = RecursiveResolver(DNSClient(settings, QueryLogger(), net), [RESOLVER])
    found, _ = discover_subdomains(result, resolver, settings,
                                   fetch=lambda d: {"old.example.test", "*.example.test", "evil.com"})
    by_name = {s.hostname: s for s in found}
    assert by_name["ns1.example.test"].origin == "dns-data"
    assert by_name["www.example.test"].origin == "guessed" and by_name["www.example.test"].verified
    assert by_name["old.example.test"].verified is False
    assert "evil.com" not in by_name and "api.example.test" not in by_name


def test_infrastructure_graph_has_only_observed_edges(run):
    g = build_infrastructure_graph(run("www.example.test"))
    assert g.has_edge("domain", "cname:edge.example.test")
    assert g.has_edge("cname:edge.example.test", "ip:93.184.215.30")
    assert not g.has_edge("domain", "ip:93.184.215.30")


def test_query_budget_is_enforced(run, net):
    r = run("example.test", max_queries=10)
    assert len(net.sent) == 10 and r.succeeded


def test_other_rcodes_are_kept_verbatim(run, net):
    net.resolver_rcode["example.test"] = dns.rcode.NOTIMP
    r = run("example.test")
    assert r.resolution_status == "OTHER_RCODE" and r.response_code == "NOTIMP"
