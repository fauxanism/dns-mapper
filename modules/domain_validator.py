"""Local domain syntax validation and normalisation. Sends no network traffic."""
from __future__ import annotations

import ipaddress
import re
import unicodedata

import idna

from .result_model import ValidationResult

MAX_INPUT = 1024
# Letters/digits/hyphen, optionally with one leading underscore (_dmarc, _sip, ...).
_LABEL = re.compile(r"^_?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_URL = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://([^/?#]*)")


def _printable(text: str) -> str:
    return "".join(c for c in text if unicodedata.category(c)[0] != "C")


def validate_domain(raw: str) -> ValidationResult:
    """Validate and normalise ``raw``.

    Returns a result with ``valid=False`` and a specific ``error_code`` rather than
    raising, so that a validation failure can be drawn like any other outcome.
    """
    raw = raw or ""
    result = ValidationResult(raw_input=_printable(raw)[:300], valid=False)

    def fail(code: str, message: str) -> ValidationResult:
        result.error_code, result.error = code, message
        return result

    if len(raw) > MAX_INPUT:
        return fail("TOO_LONG", f"Input is longer than {MAX_INPUT} characters.")
    name = raw.strip()
    if not name:
        return fail("EMPTY", "No domain name was entered.")

    match = _URL.match(name)
    if match:
        name = match.group(1).rsplit("@", 1)[-1]
        name = re.sub(r":\d+$", "", name)
        result.notes.append("A URL was entered; only its hostname was used.")

    try:
        ipaddress.ip_address(name.strip("[]"))
        return fail("IP_ADDRESS", "This is an IP address, not a domain name.")
    except ValueError:
        pass

    try:
        # UTS #46 mapping: lower-cases and normalises full-width characters and dots.
        name = idna.uts46_remap(name, std3_rules=False, transitional=False)
    except (idna.IDNAError, UnicodeError):
        bad = sorted({c for c in name if not (c.isalnum() or c in "-._")})
        shown = " ".join(repr(c) for c in bad[:5])
        return fail("INVALID_CHARACTER", f"The name contains characters that are not allowed: {shown}")

    if name.endswith("."):
        name = name[:-1]
    if not name:
        return fail("EMPTY", "The name contains no labels.")
    if not name.isascii():
        result.notes.append("Internationalised name converted to its ASCII (Punycode) form.")

    labels: list[str] = []
    for label in name.split("."):
        if not label:
            return fail("EMPTY_LABEL", "The name has an empty label (leading or consecutive dots).")
        if not label.isascii():
            try:
                label = idna.alabel(label).decode("ascii")
            except (idna.IDNAError, UnicodeError) as exc:
                return fail("INVALID_IDN", f"Label '{label}' is not a valid internationalised label: {exc}")
        if len(label) > 63:
            return fail("LABEL_TOO_LONG", f"Label '{label[:20]}…' has {len(label)} characters; the limit is 63.")
        if not _LABEL.match(label):
            bad = sorted({c for c in label if not re.match(r"[a-z0-9-]", c)})
            if bad:
                shown = " ".join(repr(c) for c in bad)
                return fail(
                    "INVALID_CHARACTER",
                    f"Label '{label}' contains characters not allowed in a domain name: {shown}. "
                    "Only letters, digits and hyphens are allowed (an underscore may only start a label).",
                )
            return fail("INVALID_HYPHEN", f"Label '{label}' may not start or end with a hyphen.")
        labels.append(label)

    ascii_name = ".".join(labels)
    if len(ascii_name) > 253:
        return fail("NAME_TOO_LONG", f"The name has {len(ascii_name)} characters; the limit is 253.")
    if labels[-1].isdigit():
        return fail("NUMERIC_TLD", f"The top-level label '{labels[-1]}' cannot be all digits.")
    if len(labels) == 1:
        result.notes.append("Single-label name: treated as a top-level domain.")

    result.valid = True
    result.ascii_name = ascii_name
    result.unicode_name = to_unicode(ascii_name)
    return result


def to_unicode(ascii_name: str) -> str:
    """Decode Punycode labels for display; undecodable labels are left as they are."""
    out = []
    for label in ascii_name.split("."):
        try:
            out.append(idna.ulabel(label) if label.startswith("xn--") else label)
        except (idna.IDNAError, UnicodeError):
            out.append(label)
    return ".".join(out)
