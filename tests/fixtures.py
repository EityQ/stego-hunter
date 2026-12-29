"""Synthetic file builders for offline tests. No binary blobs on disk."""

import binascii
import io
import random
import struct
import zipfile
import zlib


def png_chunk(chunk_type, body):
    return (struct.pack(">I", len(body)) + chunk_type + body +
            struct.pack(">I", binascii.crc32(chunk_type + body)
                        & 0xFFFFFFFF))


def make_png(width=4, height=4, color_type=2, rows=None, text_chunks=(),
             bit_depth=8, interlace=0):
    channels = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}[color_type]
    if rows is None:
        rows = [bytes([x * 10 % 256] * (width * channels))
                for x in range(height)]
    raw = b"".join(b"\x00" + row for row in rows)
    ihdr = struct.pack(">IIBBBBB", width, height, bit_depth, color_type,
                       0, 0, interlace)
    parts = [b"\x89PNG\r\n\x1a\n", png_chunk(b"IHDR", ihdr)]
    for chunk_type, body in text_chunks:
        parts.append(png_chunk(chunk_type, body))
    parts.append(png_chunk(b"IDAT", zlib.compress(raw)))
    parts.append(png_chunk(b"IEND", b""))
    return b"".join(parts)


def make_zip(entries=None):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_STORED) as archive:
        for name, content in (entries or {"note.txt": b"hello"}).items():
            archive.writestr(name, content)
    return buffer.getvalue()


def make_jpeg(exif=None, comment=None, scan=b"\x11\x22\xff\x00\x33"):
    parts = [b"\xff\xd8"]  # SOI
    app0 = b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    parts.append(b"\xff\xe0" + struct.pack(">H", len(app0) + 2) + app0)
    if exif is not None:
        body = b"Exif\x00\x00" + exif
        parts.append(b"\xff\xe1" + struct.pack(">H", len(body) + 2) + body)
    if comment is not None:
        parts.append(b"\xff\xfe" +
                     struct.pack(">H", len(comment) + 2) + comment)
    sos = bytes([1, 1, 0, 0, 63, 0])
    parts.append(b"\xff\xda" + struct.pack(">H", len(sos) + 2) + sos)
    parts.append(scan)
    parts.append(b"\xff\xd9")  # EOI
    return b"".join(parts)


def make_exif(make=b"TestCam", model=b"Model X", software=b"Editor 1.0",
              gps=False):
    """Little-endian TIFF with IFD0 ASCII tags and optional GPS pointer."""
    tags = [(0x010F, make), (0x0110, model), (0x0131, software),
            (0x0132, b"2026:12:29 10:00:00")]
    if gps:
        tags.append((0x8825, None))
    header_size = 8
    ifd_size = 2 + len(tags) * 12 + 4
    data_offset = header_size + ifd_size
    extra = bytearray()
    entries = bytearray()
    for tag, value in tags:
        if value is None:  # GPS IFD pointer (presence only)
            entries += struct.pack("<HHI", tag, 4, 1)
            entries += struct.pack("<I", data_offset + len(extra))
            continue
        blob = value + b"\x00"
        entries += struct.pack("<HHI", tag, 2, len(blob))
        if len(blob) <= 4:
            entries += blob.ljust(4, b"\x00")
        else:
            entries += struct.pack("<I", data_offset + len(extra))
            extra += blob
    tiff = b"II" + struct.pack("<H", 42) + struct.pack("<I", 8)
    tiff += struct.pack("<H", len(tags)) + entries + struct.pack("<I", 0)
    return tiff + bytes(extra)


def make_gif(comment=None):
    parts = [b"GIF89a", struct.pack("<HH", 1, 1), bytes([0, 0, 0])]
    if comment is not None:
        parts.append(b"\x21\xfe")
        for i in range(0, len(comment), 255):
            block = comment[i:i + 255]
            parts.append(bytes([len(block)]) + block)
        parts.append(b"\x00")
    # image descriptor + LZW min code + one sub-block + terminator
    parts.append(b"\x2c" + struct.pack("<HHHH", 0, 0, 1, 1) + b"\x00")
    parts.append(b"\x02\x02\x44\x01\x00")
    parts.append(b"\x3b")
    return b"".join(parts)


def make_bmp(width, height, pixel_bytes, bpp=24, declared_size=None):
    bytes_per_pixel = bpp // 8
    row_size = ((bpp * width + 31) // 32) * 4
    rows = []
    for r in range(height):
        line = pixel_bytes[r * width * bytes_per_pixel:
                           (r + 1) * width * bytes_per_pixel]
        rows.append(line.ljust(row_size, b"\x00"))
    pixels = b"".join(rows)
    data_offset = 54
    if declared_size is None:
        declared_size = data_offset + len(pixels)
    header = b"BM" + struct.pack("<IHHI", declared_size, 0, 0, data_offset)
    dib = struct.pack("<IiiHHIIiiII", 40, width, height, 1, bpp, 0,
                      len(pixels), 2835, 2835, 0, 0)
    return header + dib + pixels


def make_pdf(title="Quarterly Report", author="Jane Doe",
             producer="TestProducer 2.0"):
    info = ("<< /Title (%s) /Author (%s) /Producer (%s) >>"
            % (title, author, producer)).encode("latin1")
    return (b"%PDF-1.7\n1 0 obj\n" + info +
            b"\nendobj\ntrailer\n%%EOF\n")


def make_pe():
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    return bytes(dos) + b"PE\x00\x00" + b"\x4c\x01" + b"\x00" * 32


def noisy_values(count, seed=42, randomise_lsb=True):
    """Channel values with skewed pairs, optionally LSB-randomised."""
    rng = random.Random(seed)
    values = bytearray()
    for _ in range(count):
        base = rng.choice([10, 50, 90, 130, 170, 210])  # even bases
        if randomise_lsb:
            base |= rng.randint(0, 1)
        values.append(base)
    return bytes(values)
