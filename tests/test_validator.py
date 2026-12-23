import pytest

from modules.domain_validator import validate_domain


@pytest.mark.parametrize("raw,expected", [
    ("google.com", "google.com"), ("  Example.COM. ", "example.com"), ("a.b.example.co.uk", "a.b.example.co.uk"),
    ("https://user@www.example.com:8443/path?q=1", "www.example.com"), ("bücher.example", "xn--bcher-kva.example"),
    ("_dmarc.example.com", "_dmarc.example.com"), ("r3---sn-abc.example.com", "r3---sn-abc.example.com"),
    ("例え。テスト", "xn--r8jz45g.xn--zckzah"), ("com", "com"),
])
def test_valid_names_are_normalised(raw, expected):
    result = validate_domain(raw)
    assert result.valid, result.error
    assert result.ascii_name == expected


@pytest.mark.parametrize("raw,code", [
    ("", "EMPTY"), ("   ", "EMPTY"), ("invalid_domain!.com", "INVALID_CHARACTER"), ("a..com", "EMPTY_LABEL"),
    (".com", "EMPTY_LABEL"), ("-bad.com", "INVALID_HYPHEN"), ("bad-.com", "INVALID_HYPHEN"),
    ("a" * 64 + ".com", "LABEL_TOO_LONG"), (".".join(["abcdefgh"] * 30), "NAME_TOO_LONG"),
    ("192.0.2.1", "IP_ADDRESS"), ("2001:db8::1", "IP_ADDRESS"), ("example.123", "NUMERIC_TLD"),
    ("x" * 5000, "TOO_LONG"), ("a b.com", "INVALID_CHARACTER"), ("$(id).com", "INVALID_CHARACTER"),
    ("../../etc/passwd", "EMPTY_LABEL"), ("invalid_domain.com", "INVALID_CHARACTER"),
])
def test_invalid_names_report_a_specific_reason(raw, code):
    result = validate_domain(raw)
    assert not result.valid
    assert result.error_code == code and result.error
