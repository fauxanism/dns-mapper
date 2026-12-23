"""Web interface, exports and security behaviour."""
import re

import pytest

from app import create_app
from modules.analyzer import DomainAnalyzer
from modules.config import Settings
from tests.conftest import RESOLVER, ROOT, fake_ip_lookup


@pytest.fixture
def client(net, tmp_path):
    settings = Settings(resolvers=(RESOLVER,), root_hints=(("a", ROOT),), dns_timeout=0.2, trust_anchors=())
    app = create_app(settings, DomainAnalyzer(settings, net, fake_ip_lookup), tmp_path)
    app.testing = True
    return app.test_client()


def analyse(client, **form):
    response = client.post("/analyze", data=form)
    assert response.status_code == 303
    return response.headers["Location"].rsplit("/", 1)[1]


@pytest.mark.parametrize("domain", ["example.test", "missing.test", "invalid_domain!.com"])
def test_page_and_all_exports(client, domain):
    rid = analyse(client, domain=domain, intel="on")
    page = client.get(f"/results/{rid}").get_data(as_text=True)
    assert "Resolution timeline" in page and "Query log" in page
    for mode in ("architecture", "infrastructure"):
        for fmt in ("png", "svg", "pdf"):
            response = client.get(f"/diagram/{rid}/{mode}.{fmt}?download=1")
            assert response.status_code == 200 and len(response.data) > 1000
            assert "attachment" in response.headers["Content-Disposition"]
    report = client.get(f"/export/{rid}.json")
    assert report.status_code == 200 and report.get_json()["id"] == rid


def test_output_is_escaped(client):
    rid = analyse(client, domain="example.test")
    assert "<script>alert" not in client.get(f"/results/{rid}").get_data(as_text=True)
    rid = analyse(client, domain="<script>alert(1)</script>")
    assert "<script>alert" not in client.get(f"/results/{rid}").get_data(as_text=True)


@pytest.mark.parametrize("path", [
    "/export/../../app.json", "/export/..%2f..%2fapp.json", "/export/" + "0" * 32 + ".json",
    "/diagram/%2e%2e/architecture.svg", "/results/nope"])
def test_path_traversal_and_unknown_ids(client, path):
    assert client.get(path).status_code == 404


def test_unknown_mode_or_format(client):
    rid = analyse(client, domain="example.test")
    assert client.get(f"/diagram/{rid}/other.svg").status_code == 404
    assert client.get(f"/diagram/{rid}/architecture.exe").status_code == 404


def test_bad_options_are_rejected(client):
    assert client.post("/analyze", data={"domain": "example.test", "type": "ANY"}).status_code == 400
    assert client.post("/analyze", data={"domain": "example.test", "resolver": "evil.com"}).status_code == 400


def test_api(client):
    assert client.post("/api/analyze", json={"domain": "missing.test"}).get_json()["resolution_status"] == "NXDOMAIN"
    assert client.post("/api/analyze", data="x").status_code == 400


def test_cross_site_and_rate_limit(client):
    assert client.post("/analyze", data={"domain": ""}, headers={"Origin": "https://evil.example"}).status_code == 403
    codes = [client.post("/analyze", data={"domain": ""}).status_code for _ in range(25)]
    assert codes[0] == 303 and codes[-1] == 429


def test_download_name_is_safe(client):
    rid = analyse(client, domain="../../x")
    name = client.get(f"/export/{rid}.json").headers["Content-Disposition"]
    assert re.search(r"filename=invalid-input-dns-report\.json", name)
