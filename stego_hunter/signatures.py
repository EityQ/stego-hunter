"""Magic-byte file-type identification and embedded-signature scanning.

Signature scanning is the classic file-carving approach: search the raw
byte stream for the magic bytes that start known container/executable
formats. A bare magic match is not proof of an embedded file (short
magics occur by chance inside compressed or encrypted data), so every
candidate is additionally validated against the structural fields that
follow the magic wherever the format allows it, and the result carries
an explicit confidence level.
"""

import struct

# (magic, type id, human label)
_MAGICS = [
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image"),
    (b"\xff\xd8\xff", "jpeg", "JPEG image"),
    (b"GIF87a", "gif", "GIF image"),
    (b"GIF89a", "gif", "GIF image"),
    (b"BM", "bmp", "BMP image"),
    (b"%PDF-", "pdf", "PDF document"),
    (b"PK\x03\x04", "zip", "ZIP archive"),
    (b"PK\x05\x06", "zip", "ZIP archive (empty)"),
    (b"PK\x07\x08", "zip", "ZIP archive (spanned)"),
    (b"Rar!\x1a\x07\x01\x00", "rar", "RAR archive"),
    (b"Rar!\x1a\x07\x00", "rar", "RAR archive"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7z archive"),
    (b"\x1f\x8b\x08", "gzip", "gzip stream"),
    (b"\x7fELF", "elf", "ELF executable"),
    (b"MZ", "pe", "PE executable"),
]

TYPE_LABELS = {
    "png": "PNG image", "jpeg": "JPEG image", "gif": "GIF image",
    "bmp": "BMP image", "pdf": "PDF document", "zip": "ZIP archive",
    "rar": "RAR archive", "7z": "7z archive", "gzip": "gzip stream",
    "elf": "ELF executable", "pe": "PE executable", "unknown": "unknown",
}

# Types whose containers legitimately embed other files/objects, so an
# embedded signature inside one is weaker evidence than inside an image.
CONTAINER_TYPES = {"zip", "rar", "7z", "gzip", "pdf", "pe", "elf"}


def identify(data, offset=0):
    """Identify the type at ``offset`` by magic bytes, or 'unknown'."""
    for magic, type_id, _label in _MAGICS:
        if data[offset:offset + len(magic)] == magic:
            if type_id == "bmp" and not _looks_like_bmp(data, offset):
                continue
            if type_id == "pe" and not _looks_like_pe(data, offset):
                continue
            return type_id
    return "unknown"


def _looks_like_bmp(data, offset):
    # 'BM' alone is two common ASCII letters; require a plausible DIB
    # header size and a data offset inside the file.
    if len(data) - offset < 26:
        return False
    dib_size = struct.unpack_from("<I", data, offset + 14)[0]
    data_offset = struct.unpack_from("<I", data, offset + 10)[0]
    return dib_size in (12, 40, 52, 56, 108, 124) and \
        14 + dib_size <= data_offset <= len(data) - offset


def _looks_like_pe(data, offset):
    """True only if the DOS header points at a real PE signature.

    'MZ' occurs constantly in compressed data; requiring the 'PE\\0\\0'
    signature at the e_lfanew offset (0x3C) is what separates a real
    embedded PE from a two-byte coincidence.
    """
    if len(data) - offset < 0x40:
        return False
    e_lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
    if e_lfanew == 0 or e_lfanew > 4096:
        return False
    start = offset + e_lfanew
    return data[start:start + 4] == b"PE\x00\x00"


def _validate_zip(data, offset):
    """Check a ZIP local-file header's fields for plausibility."""
    if data[offset:offset + 4] == b"PK\x05\x06":
        return "high", "end-of-central-directory record"
    if data[offset:offset + 4] == b"PK\x07\x08":
        return "medium", "spanned-archive marker"
    if len(data) - offset < 30:
        return "low", "truncated local-file header"
    (_sig, _ver, _flags, method, _time, _date, _crc, _comp, _uncomp,
     name_len, extra_len) = struct.unpack_from("<IHHHHHIIIHH", data, offset)
    if method not in (0, 8, 9, 12, 14, 95, 96, 97, 98, 99):
        return "low", "implausible compression method %d" % method
    if name_len == 0 or name_len > 1024 or extra_len > 65535:
        return "low", "implausible filename/extra length"
    name_start = offset + 30
    name = data[name_start:name_start + name_len]
    if len(name) < name_len or not all(0x20 <= b < 0x7F for b in name):
        return "low", "non-printable entry filename"
    return "high", "local-file header for entry %r" % \
        name.decode("ascii", "replace")


def _validate_gzip(data, offset):
    if len(data) - offset < 10:
        return "low", "truncated gzip header"
    flags = data[offset + 3]
    if flags & 0xE0:  # reserved flag bits must be zero (RFC 1952)
        return "low", "reserved gzip flag bits set"
    return "high", "gzip header, flags 0x%02x" % flags


def _validate_pdf(data, offset):
    version = data[offset + 5:offset + 8]
    if len(version) == 3 and version[0:1].isdigit() and \
            version[1:2] == b"." and version[2:3].isdigit():
        return "high", "PDF version %s" % version.decode("ascii")
    return "low", "no plausible PDF version after header"


def _validate_elf(data, offset):
    if len(data) - offset < 16:
        return "low", "truncated ELF identification"
    ei_class, ei_data, ei_version = data[offset + 4:offset + 7]
    if ei_class in (1, 2) and ei_data in (1, 2) and ei_version == 1:
        bits = "64-bit" if ei_class == 2 else "32-bit"
        endian = "little-endian" if ei_data == 1 else "big-endian"
        return "high", "ELF %s %s header" % (bits, endian)
    return "low", "implausible ELF class/data/version bytes"


_VALIDATORS = {
    "zip": _validate_zip,
    "gzip": _validate_gzip,
    "pdf": _validate_pdf,
    "elf": _validate_elf,
}

# Signatures searched for at non-zero offsets. RAR/7z magics are long
# enough (7-8 bytes) that a match alone is high confidence; PE requires
# the PE-signature cross-check in _looks_like_pe.
_SCAN = [
    (b"PK\x03\x04", "zip"), (b"PK\x05\x06", "zip"),
    (b"PK\x07\x08", "zip"),
    (b"Rar!\x1a\x07\x01\x00", "rar"), (b"Rar!\x1a\x07\x00", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"%PDF-", "pdf"),
    (b"\x7fELF", "elf"),
    (b"MZ", "pe"),
]

MAX_EMBEDDED = 100


def scan_embedded(data):
    """Find embedded archive/executable signatures at offsets > 0.

    Returns (findings, truncated). Each finding is a dict with offset,
    type, label, confidence ('high'/'medium'/'low') and a detail string
    explaining what structural check passed or failed.
    """
    findings = []
    seen = set()
    for magic, type_id in _SCAN:
        start = 1
        while True:
            offset = data.find(magic, start)
            if offset < 0:
                break
            start = offset + 1
            if (offset, type_id) in seen:
                continue
            seen.add((offset, type_id))
            if type_id == "pe":
                if not _looks_like_pe(data, offset):
                    continue  # bare 'MZ' is noise, never reported
                confidence, detail = "high", \
                    "DOS header with PE signature at e_lfanew"
            elif type_id in ("rar", "7z"):
                confidence, detail = "high", \
                    "%d-byte magic signature" % len(magic)
            else:
                confidence, detail = _VALIDATORS[type_id](data, offset)
            findings.append({
                "offset": offset,
                "type": type_id,
                "label": TYPE_LABELS[type_id],
                "confidence": confidence,
                "detail": detail,
            })
    findings.sort(key=lambda f: f["offset"])
    truncated = len(findings) > MAX_EMBEDDED
    return findings[:MAX_EMBEDDED], truncated
