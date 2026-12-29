"""Printable-strings extraction with suspicious-content flags.

Equivalent in spirit to the Unix ``strings`` utility, restricted to
ASCII and UTF-16LE runs, with three heuristic flags on top: URLs,
base64-looking blobs, and high-Shannon-entropy strings. The flags are
triage aids, not verdicts: legitimate metadata (XMP packets, ICC
profiles, software strings) routinely contains all three.
"""

import math
import re
from collections import Counter

_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,}")
# Negative lookbehind stops the match starting one character early
# when a UTF-16LE string follows ASCII text (the last ASCII character
# plus the separator NUL otherwise looks like a UTF-16LE pair).
_UTF16_RE = re.compile(rb"(?<![\x20-\x7e])(?:[\x20-\x7e]\x00){4,}")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

BASE64_MIN_LENGTH = 40
HIGH_ENTROPY_MIN_LENGTH = 20
HIGH_ENTROPY_THRESHOLD = 4.5  # bits per character, printable-ASCII max ~6.57
MAX_STRING_CHARS = 200


def shannon_entropy(text):
    """Shannon entropy of a string in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total)
                for c in counts.values())


def flag_string(text):
    """Return heuristic flags for one extracted string."""
    flags = []
    if _URL_RE.search(text):
        flags.append("url")
    # Search for a base64 token inside the string rather than
    # requiring the whole string to match: extracted strings often
    # merge across structure boundaries (chunk CRCs, length fields),
    # which would otherwise hide a real blob.
    for match in _BASE64_RE.finditer(text):
        token = match.group()
        if not _HEX_RE.match(token) and \
                any(c.isupper() for c in token) and \
                any(c.islower() for c in token) and \
                any(c.isdigit() for c in token) and \
                shannon_entropy(token) >= 4.0:
            flags.append("base64-looking")
            break
    if len(text) >= HIGH_ENTROPY_MIN_LENGTH and \
            shannon_entropy(text) >= HIGH_ENTROPY_THRESHOLD and \
            " " not in text:
        flags.append("high-entropy")
    return flags


def extract_strings(data, min_length=6):
    """Extract ASCII and UTF-16LE printable strings.

    Returns a list of dicts: offset, encoding, text (clipped for
    display), length (full), entropy, flags.
    """
    found = []
    for match in _ASCII_RE.finditer(data):
        if len(match.group()) < min_length:
            continue
        text = match.group().decode("ascii")
        found.append(_entry(match.start(), "ascii", text))
    for match in _UTF16_RE.finditer(data):
        text = match.group().decode("utf-16-le")
        if len(text) < min_length:
            continue
        # An ASCII run also matches the UTF-16 pattern shifted by one
        # byte in some alignments; the NUL-interleaved form is what
        # distinguishes a real UTF-16LE string, which the regex above
        # already requires, so no de-duplication is needed.
        found.append(_entry(match.start(), "utf-16le", text))
    found.sort(key=lambda s: s["offset"])
    return found


def _entry(offset, encoding, text):
    return {
        "offset": offset,
        "encoding": encoding,
        "text": text[:MAX_STRING_CHARS] +
                ("... [truncated]" if len(text) > MAX_STRING_CHARS else ""),
        "length": len(text),
        "entropy": round(shannon_entropy(text), 3),
        "flags": flag_string(text),
    }
