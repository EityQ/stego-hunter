"""Structural parsing of PNG, JPEG, GIF, BMP and PDF files.

Each parser walks the format's own structure (PNG chunks, JPEG marker
segments, GIF blocks) instead of searching for end markers in the raw
bytes. That distinction matters: a JPEG EXIF thumbnail contains its
own FFD9 end-of-image marker inside an APP1 segment, and compressed
scan data can contain any byte pair by chance. Only a structural walk
knows where the real logical end of file is, which is what makes
appended-data (overlay) detection reliable.

Parsers never raise on malformed input; they return what they could
parse plus a list of structural problems.
"""

import binascii
import re
import struct
import zlib

MAX_TEXT_VALUE = 500  # characters of a metadata value kept in a report


def _clip(text):
    text = text.strip()
    if len(text) > MAX_TEXT_VALUE:
        return text[:MAX_TEXT_VALUE] + "... [truncated]"
    return text


# ---------------------------------------------------------------- PNG

def parse_png(data):
    """Return dict: metadata list, logical_end offset or None, problems."""
    result = {"metadata": [], "logical_end": None, "problems": [],
              "ihdr": None, "idat": b""}
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        result["problems"].append("missing PNG signature")
        return result
    pos = 8
    idat = bytearray()
    while pos + 8 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        chunk_type = data[pos + 4:pos + 8]
        start, end = pos + 8, pos + 8 + length
        if end + 4 > len(data):
            result["problems"].append(
                "truncated %s chunk at offset %d"
                % (chunk_type.decode("latin1"), pos))
            break
        body = data[start:end]
        crc_stored = struct.unpack_from(">I", data, end)[0]
        if binascii.crc32(chunk_type + body) & 0xFFFFFFFF != crc_stored:
            result["problems"].append(
                "CRC mismatch in %s chunk at offset %d"
                % (chunk_type.decode("latin1"), pos))
        if chunk_type == b"IHDR" and length >= 13:
            (width, height, bit_depth, color_type, _comp, _filt,
             interlace) = struct.unpack_from(">IIBBBBB", body, 0)
            result["ihdr"] = {"width": width, "height": height,
                              "bit_depth": bit_depth,
                              "color_type": color_type,
                              "interlace": interlace}
        elif chunk_type == b"IDAT":
            idat += body
        elif chunk_type in (b"tEXt", b"zTXt", b"iTXt"):
            entry = _png_text_chunk(chunk_type, body)
            if entry:
                entry["offset"] = pos
                result["metadata"].append(entry)
        elif chunk_type == b"IEND":
            result["logical_end"] = end + 4
            break
        pos = end + 4
    else:
        if result["logical_end"] is None:
            result["problems"].append("no IEND chunk found")
    result["idat"] = bytes(idat)
    return result


def _png_text_chunk(chunk_type, body):
    try:
        if chunk_type == b"tEXt":
            keyword, _sep, text = body.partition(b"\x00")
            return {"source": "PNG tEXt",
                    "key": keyword.decode("latin1", "replace"),
                    "value": _clip(text.decode("latin1", "replace"))}
        if chunk_type == b"zTXt":
            keyword, _sep, rest = body.partition(b"\x00")
            if not rest:
                return None
            text = zlib.decompress(rest[1:], bufsize=65536)
            return {"source": "PNG zTXt",
                    "key": keyword.decode("latin1", "replace"),
                    "value": _clip(text.decode("latin1", "replace"))}
        # iTXt: keyword \0 compression-flag compression-method
        # language \0 translated-keyword \0 UTF-8 text
        keyword, _sep, rest = body.partition(b"\x00")
        if len(rest) < 2:
            return None
        compressed = rest[0]
        _lang, _s, rest = rest[2:].partition(b"\x00")
        _translated, _s, text = rest.partition(b"\x00")
        if compressed:
            text = zlib.decompress(text, bufsize=65536)
        return {"source": "PNG iTXt",
                "key": keyword.decode("latin1", "replace"),
                "value": _clip(text.decode("utf-8", "replace"))}
    except (zlib.error, UnicodeDecodeError):
        return {"source": "PNG " + chunk_type.decode("latin1"),
                "key": "?", "value": "[undecodable text chunk]"}


# --------------------------------------------------------------- JPEG

def parse_jpeg(data):
    """Walk JPEG marker segments to the real EOI (FF D9).

    Entropy-coded scan data after SOS is skipped byte-wise honouring
    0xFF00 byte stuffing and RSTn restart markers, so an FFD9 pair
    inside scan data or inside an EXIF thumbnail is never mistaken
    for the end of the image.
    """
    result = {"metadata": [], "logical_end": None, "problems": [],
              "gps_present": False}
    if data[:2] != b"\xff\xd8":
        result["problems"].append("missing JPEG SOI marker")
        return result
    pos = 2
    while pos < len(data):
        if data[pos] != 0xFF:
            result["problems"].append(
                "expected marker at offset %d" % pos)
            break
        marker_at = pos
        while pos < len(data) and data[pos] == 0xFF:
            pos += 1  # fill bytes
        if pos >= len(data):
            break
        marker = data[pos]
        pos += 1
        if marker == 0xD9:  # EOI
            result["logical_end"] = pos
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:
            continue  # standalone markers carry no length
        if pos + 2 > len(data):
            result["problems"].append("truncated segment header")
            break
        seg_len = struct.unpack_from(">H", data, pos)[0]
        if seg_len < 2 or pos + seg_len > len(data):
            result["problems"].append(
                "segment FF%02X at offset %d overruns file"
                % (marker, marker_at))
            break
        body = data[pos + 2:pos + seg_len]
        if marker == 0xE1 and body[:6] == b"Exif\x00\x00":
            exif, gps = _parse_exif(body[6:])
            for entry in exif:
                entry["offset"] = marker_at
            result["metadata"].extend(exif)
            result["gps_present"] = result["gps_present"] or gps
        elif marker == 0xFE:  # COM comment segment
            result["metadata"].append({
                "source": "JPEG COM", "key": "Comment", "offset": marker_at,
                "value": _clip(body.decode("latin1", "replace"))})
        pos += seg_len
        if marker == 0xDA:  # SOS: entropy-coded data until next marker
            pos = _skip_entropy(data, pos)
            if pos is None:
                result["problems"].append("scan data runs to end of file")
                break
    if result["logical_end"] is None and not result["problems"]:
        result["problems"].append("no EOI (FF D9) marker found")
    return result


def _skip_entropy(data, pos):
    """Return offset of the 0xFF starting the marker after scan data."""
    while pos < len(data):
        if data[pos] == 0xFF:
            nxt = data[pos + 1] if pos + 1 < len(data) else None
            if nxt == 0x00 or (nxt is not None and 0xD0 <= nxt <= 0xD7):
                pos += 2  # stuffed byte or restart marker
                continue
            return pos
        pos += 1
    return None


_EXIF_TAGS = {0x010F: "Make", 0x0110: "Model", 0x0131: "Software",
              0x0132: "DateTime", 0x9003: "DateTimeOriginal",
              0x010E: "ImageDescription", 0x013B: "Artist"}
_TYPE_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _parse_exif(tiff):
    """Parse a TIFF/EXIF block. Returns (metadata entries, gps_present).

    Only presence of a GPS IFD is reported, never coordinates.
    """
    entries = []
    gps = False
    if len(tiff) < 8:
        return entries, gps
    if tiff[:2] == b"II":
        endian = "<"
    elif tiff[:2] == b"MM":
        endian = ">"
    else:
        return entries, gps
    if struct.unpack_from(endian + "H", tiff, 2)[0] != 42:
        return entries, gps
    ifd0 = struct.unpack_from(endian + "I", tiff, 4)[0]

    def read_ifd(offset, depth=0):
        nonlocal gps
        if depth > 2 or offset + 2 > len(tiff):
            return
        count = struct.unpack_from(endian + "H", tiff, offset)[0]
        for i in range(count):
            at = offset + 2 + i * 12
            if at + 12 > len(tiff):
                return
            tag, typ, num = struct.unpack_from(endian + "HHI", tiff, at)
            raw_value = tiff[at + 8:at + 12]
            if tag == 0x8825:  # GPS IFD pointer
                gps = True
                continue
            if tag == 0x8769:  # Exif sub-IFD pointer
                read_ifd(struct.unpack(endian + "I", raw_value)[0],
                         depth + 1)
                continue
            if tag not in _EXIF_TAGS or typ != 2:  # ASCII only
                continue
            size = num * _TYPE_SIZES.get(typ, 1)
            if size <= 4:
                raw = raw_value[:size]
            else:
                value_at = struct.unpack(endian + "I", raw_value)[0]
                raw = tiff[value_at:value_at + size]
            text = raw.split(b"\x00")[0].decode("latin1", "replace")
            if text.strip():
                entries.append({"source": "JPEG EXIF",
                                "key": _EXIF_TAGS[tag],
                                "value": _clip(text)})

    read_ifd(ifd0)
    return entries, gps


# ---------------------------------------------------------------- GIF

def parse_gif(data):
    """Walk GIF blocks to the 0x3B trailer; collect comment extensions."""
    result = {"metadata": [], "logical_end": None, "problems": []}
    if data[:6] not in (b"GIF87a", b"GIF89a") or len(data) < 13:
        result["problems"].append("missing GIF header")
        return result
    packed = data[10]
    pos = 13
    if packed & 0x80:  # global colour table
        pos += 3 * (2 ** ((packed & 0x07) + 1))

    def sub_blocks(pos):
        chunks = []
        while pos < len(data):
            size = data[pos]
            pos += 1
            if size == 0:
                return b"".join(chunks), pos
            chunks.append(data[pos:pos + size])
            pos += size
        return b"".join(chunks), None

    while pos < len(data):
        introducer = data[pos]
        if introducer == 0x3B:  # trailer
            result["logical_end"] = pos + 1
            return result
        if introducer == 0x21:  # extension
            if pos + 2 > len(data):
                break
            label = data[pos + 1]
            body, pos = sub_blocks(pos + 2)
            if pos is None:
                break
            if label == 0xFE and body:  # comment extension
                result["metadata"].append({
                    "source": "GIF comment", "key": "Comment",
                    "value": _clip(body.decode("latin1", "replace"))})
        elif introducer == 0x2C:  # image descriptor
            if pos + 10 > len(data):
                break
            img_packed = data[pos + 9]
            pos += 10
            if img_packed & 0x80:  # local colour table
                pos += 3 * (2 ** ((img_packed & 0x07) + 1))
            pos += 1  # LZW minimum code size
            _body, pos = sub_blocks(pos)
            if pos is None:
                break
        else:
            result["problems"].append(
                "unknown GIF block 0x%02X at offset %d" % (introducer, pos))
            return result
    result["problems"].append("no GIF trailer (0x3B) found")
    return result


# ---------------------------------------------------------------- BMP

def parse_bmp(data):
    """Parse BMP headers. logical_end is the declared file size."""
    result = {"metadata": [], "logical_end": None, "problems": [],
              "bmp": None}
    if data[:2] != b"BM" or len(data) < 26:
        result["problems"].append("missing BMP header")
        return result
    declared = struct.unpack_from("<I", data, 2)[0]
    data_offset = struct.unpack_from("<I", data, 10)[0]
    dib_size = struct.unpack_from("<I", data, 14)[0]
    info = {"declared_size": declared, "data_offset": data_offset,
            "dib_size": dib_size}
    if dib_size >= 40 and len(data) >= 54:
        width, height = struct.unpack_from("<ii", data, 18)
        planes, bpp = struct.unpack_from("<HH", data, 26)
        compression = struct.unpack_from("<I", data, 30)[0]
        info.update({"width": width, "height": height, "planes": planes,
                     "bpp": bpp, "compression": compression})
    result["bmp"] = info
    if 0 < declared <= len(data):
        result["logical_end"] = declared
    elif declared > len(data):
        result["problems"].append(
            "declared BMP size %d exceeds actual size %d"
            % (declared, len(data)))
    return result


# ---------------------------------------------------------------- PDF

_PDF_META_RE = re.compile(
    rb"/(Title|Author|Producer|Creator|CreationDate|ModDate|Subject|"
    rb"Keywords)\s*(\((?:\\.|[^\\()])*\)|<[0-9A-Fa-f\s]*>)")


def parse_pdf_metadata(data):
    """Extract document-info dictionary strings from raw PDF bytes.

    This reads the uncompressed info dictionary only; metadata inside
    compressed object streams or XMP packets is out of scope.
    """
    entries = []
    seen = set()
    for match in _PDF_META_RE.finditer(data):
        key = match.group(1).decode("ascii")
        raw = match.group(2)
        if raw.startswith(b"<"):
            hex_text = re.sub(rb"\s", b"", raw[1:-1])
            if len(hex_text) % 2:
                hex_text += b"0"
            try:
                blob = bytes.fromhex(hex_text.decode("ascii"))
            except ValueError:
                continue
        else:
            blob = _pdf_unescape(raw[1:-1])
        if blob[:2] == b"\xfe\xff":
            text = blob[2:].decode("utf-16-be", "replace")
        else:
            text = blob.decode("latin1", "replace")
        text = _clip(text)
        if text and (key, text) not in seen:
            seen.add((key, text))
            entries.append({"source": "PDF info", "key": key,
                            "value": text, "offset": match.start()})
    return entries


def _pdf_unescape(blob):
    out = bytearray()
    i = 0
    escapes = {ord("n"): 10, ord("r"): 13, ord("t"): 9, ord("b"): 8,
               ord("f"): 12, ord("("): 40, ord(")"): 41, ord("\\"): 92}
    while i < len(blob):
        byte = blob[i]
        if byte == 0x5C and i + 1 < len(blob):  # backslash
            nxt = blob[i + 1]
            if nxt in escapes:
                out.append(escapes[nxt])
                i += 2
            elif 0x30 <= nxt <= 0x37:  # up to 3 octal digits
                j = i + 1
                digits = b""
                while j < len(blob) and len(digits) < 3 and \
                        0x30 <= blob[j] <= 0x37:
                    digits += blob[j:j + 1]
                    j += 1
                out.append(int(digits, 8) & 0xFF)
                i = j
            else:
                out.append(nxt)
                i += 2
        else:
            out.append(byte)
            i += 1
    return bytes(out)
