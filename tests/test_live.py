"""Integration tests against the real internet: pytest -m live"""
import secrets

import pytest

from modules.analyzer import DomainAnalyzer, Options
from modules.config import Settings
from modules.graph_generator import render

pytestmark = pytest.mark.live


def analyse(domain, qtype="A", resolver=""):
    result = DomainAnalyzer(Settings()).analyze(domain, Options(qtype, resolver, ip_intelligence=False))
    assert render(result, "architecture", "svg") and render(result, "infrastructure", "svg")
    return result


@pytest.mark.parametrize("domain", ["google.com", "facebook.com", "youtube.com", "yahoo.com", "instagram.com"])
def test_major_sites(domain):
    r = analyse(domain)
    assert r.succeeded and r.trace_status == "SUCCESS" and r.delegation.nameservers


def test_nxdomain():
    r = analyse(f"dnsmapper-{secrets.token_hex(8)}.iana.org")
    assert r.resolution_status == "NXDOMAIN" and r.stage("authoritative").is_failure_point


def test_compact_denial():
    # Resolvers differ in the rcode they relay here, but the name must never be described as existing.
    r = analyse(f"dnsmapper-{secrets.token_hex(8)}.example.com")
    assert r.trace_status == "NXDOMAIN" and "does not exist" in r.diagnostic.headline


def test_nodata():
    assert analyse("example.com", "CAA").resolution_status == "NODATA"


def test_dnssec_valid_and_broken():
    assert analyse("cloudflare.com").dnssec.validation == "succeeded"
    assert analyse("dnssec-failed.org", resolver="1.1.1.1").dnssec.validation == "failed"


def test_refused():
    # An authoritative-only server refuses recursion.
    assert analyse("example.com", resolver="216.239.32.10").resolution_status == "REFUSED"


def test_timeout():
    # 192.0.2.1 is a reserved documentation address where nothing answers.
    assert analyse("example.com", resolver="192.0.2.1").resolution_status == "TIMEOUT"
