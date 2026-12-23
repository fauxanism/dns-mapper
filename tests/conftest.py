"""A miniature, deterministic DNS hierarchy. No test here touches the internet."""
from __future__ import annotations

from dataclasses import dataclass, field

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from modules.analyzer import DomainAnalyzer, Options
from modules.config import Settings

RESOLVER, ROOT, TLD = "9.9.9.9", "198.41.0.4", "192.5.6.30"
AUTH1, AUTH2 = "8.8.1.1", "8.8.2.2"
SOA = "ns1.example.test. admin.example.test. 7 3600 600 86400 300"


@dataclass
class Zone:
    name: str
    records: dict[tuple[str, str], list[str]] = field(default_factory=dict)
    children: dict[str, list[tuple[str, str]]] = field(default_factory=dict)  # child -> [(ns, glue)]
    ds: dict[str, list[str]] = field(default_factory=dict)
    private_key: object = None
    dnskey: object = None

    def __post_init__(self) -> None:
        self.records.setdefault((self.name, "SOA"), [SOA])

    def sign(self) -> str:
        """Enable DNSSEC; returns the DS record for the parent."""
        self.private_key = ed25519.Ed25519PrivateKey.generate()
        self.dnskey = dns.dnssec.make_dnskey(self.private_key.public_key(), "ED25519", flags=257)
        self.records[(self.name, "DNSKEY")] = [self.dnskey.to_text()]
        return dns.dnssec.make_ds(dns.name.from_text(self.name), self.dnskey, "SHA256").to_text()

    def rrset(self, name: str, kind: str, values: list[str]) -> dns.rrset.RRset:
        return dns.rrset.from_text_list(dns.name.from_text(name), 300, "IN", kind, values)

    def put(self, section: list, rrset: dns.rrset.RRset, dnssec: bool) -> None:
        section.append(rrset)
        if self.private_key and dnssec:
            sig = dns.dnssec.sign(rrset, self.private_key, dns.name.from_text(self.name), self.dnskey, lifetime=3600)
            section.append(dns.rrset.from_rdata(rrset.name, 300, sig))

    def answer(self, query: dns.message.Message) -> dns.message.Message:
        q = query.question[0]
        name, kind = q.name.to_text(omit_final_dot=True) or ".", dns.rdatatype.to_text(q.rdtype)
        dnssec = bool(query.ednsflags & dns.flags.DO)
        reply = dns.message.make_response(query)
        for child, servers in self.children.items():
            if (name == child or name.endswith("." + child)) and not (name == child and kind == "DS"):
                reply.authority.append(self.rrset(child, "NS", [ns + "." for ns, _ in servers]))
                for ns, ip in servers:
                    if ip:
                        reply.additional.append(self.rrset(ns, "A", [ip]))
                return reply
        reply.flags |= dns.flags.AA
        if kind == "DS" and name in self.ds:
            self.put(reply.answer, self.rrset(name, "DS", self.ds[name]), dnssec)
            return reply
        for _ in range(12):
            if (name, kind) in self.records:
                self.put(reply.answer, self.rrset(name, kind, self.records[(name, kind)]), dnssec)
                return reply
            if (name, "CNAME") not in self.records:
                break
            target = self.records[(name, "CNAME")][0]
            if any(r.name == dns.name.from_text(name) for r in reply.answer):
                return reply  # loop: stop like a real server
            self.put(reply.answer, self.rrset(name, "CNAME", [target]), dnssec)
            name = target.rstrip(".")
            if not name.endswith(self.name) and self.name != ".":
                return reply
        known = {n for n, _ in self.records} | set(self.children)
        if not any(n == name or n.endswith("." + name) for n in known):
            reply.set_rcode(dns.rcode.NXDOMAIN)
        self.put(reply.authority, self.rrset(self.name, "SOA", self.records[(self.name, "SOA")]), dnssec)
        return reply


class FakeInternet:
    """Routes queries by destination IP and records everything that was sent."""

    def __init__(self) -> None:
        self.example = Zone("example.test", {
            ("example.test", "A"): ["93.184.215.14"],
            ("example.test", "AAAA"): ["2606:2800:21f:cb07:6820:80da:af6b:8b2c"],
            ("example.test", "NS"): ["ns1.example.test.", "ns2.example.test."],
            ("example.test", "MX"): ["10 mail.example.test."],
            ("example.test", "TXT"): ['"v=spf1 -all" "<script>alert(1)</script>"'],
            ("ns1.example.test", "A"): [AUTH1], ("ns2.example.test", "A"): [AUTH2],
            ("mail.example.test", "A"): ["93.184.215.20"],
            ("www.example.test", "CNAME"): ["edge.example.test."],
            ("edge.example.test", "A"): ["93.184.215.30"],
            ("loop1.example.test", "CNAME"): ["loop2.example.test."],
            ("loop2.example.test", "CNAME"): ["loop1.example.test."],
            ("dangling.example.test", "CNAME"): ["gone.example.test."],
        })
        self.tld = Zone("test", children={"example.test": [("ns1.example.test", AUTH1), ("ns2.example.test", AUTH2)]})
        self.root = Zone(".", children={"test": [("a.tld-servers.test", TLD)]})
        self.zones = {ROOT: self.root, TLD: self.tld, AUTH1: self.example, AUTH2: self.example}
        self.behaviour: dict[str, object] = {}   # ip -> "timeout" | "unreachable" | rcode
        self.resolver_rcode: dict[str, int] = {}  # qname -> rcode forced at the resolver
        self.sent: list[tuple[str, str, str]] = []

    def __call__(self, query: dns.message.Message, ip: str, timeout: float):
        reply, tcp = self.route(query, ip)
        return dns.message.from_wire(reply.to_wire(max_size=65535)), tcp  # as a real network would deliver it

    def route(self, query: dns.message.Message, ip: str):
        q = query.question[0]
        self.sent.append((ip, q.name.to_text(omit_final_dot=True), dns.rdatatype.to_text(q.rdtype)))
        mode = self.behaviour.get(ip)
        if mode == "timeout":
            raise dns.exception.Timeout
        if mode == "unreachable":
            raise OSError(51, "Network is unreachable")
        if mode is not None:
            reply = dns.message.make_response(query)
            reply.set_rcode(mode)
            return reply, False
        if ip == RESOLVER:
            return self.recurse(query), False
        if ip not in self.zones:
            raise dns.exception.Timeout
        return self.zones[ip].answer(query), False

    def recurse(self, query: dns.message.Message) -> dns.message.Message:
        name = query.question[0].name.to_text(omit_final_dot=True)
        if name in self.resolver_rcode and not query.flags & dns.flags.CD:
            reply = dns.message.make_response(query)
            reply.set_rcode(self.resolver_rcode[name])
        else:
            zone = self.example if name.endswith("example.test") else self.tld if name.endswith("test") else self.root
            reply = zone.answer(query)
        reply.flags = (reply.flags | dns.flags.RA) & ~dns.flags.AA
        return reply

    def sign_all(self) -> tuple[str, ...]:
        """Sign every zone and link them; returns the trust anchors."""
        self.tld.ds["example.test"] = [self.example.sign()]
        self.root.ds["test"] = [self.tld.sign()]
        return (self.root.sign(),)


def fake_ip_lookup(ip: str, timeout: float) -> dict:
    return {"asn": "64500", "asn_description": "EXAMPLE-NET", "asn_cidr": "93.184.215.0/24",
            "asn_country_code": "US", "network": {"name": "EXAMPLE"}, "entities": ["EX-1"]}


@pytest.fixture
def net() -> FakeInternet:
    return FakeInternet()


@pytest.fixture
def run(net):
    """run(domain, type) -> AnalysisResult, using the fake internet."""
    def _run(domain: str, qtype: str = "A", **overrides):
        settings = Settings(resolvers=(RESOLVER,), root_hints=(("a.root-servers.net", ROOT),), dns_timeout=0.2,
                            **{"trust_anchors": (), **overrides})
        return DomainAnalyzer(settings, net, fake_ip_lookup).analyze(domain, Options(qtype))
    return _run
