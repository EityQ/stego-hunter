"""LSB steganography statistical indicator (chi-square pairs analysis).

Sequential LSB replacement embedding drives the frequencies of each
value pair (2k, 2k+1) towards equality, because the embedded bit
randomises which member of the pair a sample becomes. The
Westfeld-Pfitzmann chi-square test measures exactly that: under the
embedding hypothesis the expected count of each pair member is the
pair average, and a chi-square statistic far below its degrees of
freedom (upper-tail p-value close to 1) is consistent with randomised
LSBs.

This is a heuristic indicator, not a detector in the proof sense.
Naturally noisy images, dithering, prior re-encoding, and synthetic
gradients can all produce anomalous statistics, and modern embedding
(scattered placement, LSB matching, compressed/encrypted payloads at
low embedding rates) can evade it entirely. Results therefore only
ever raise a file to 'suspicious', never to 'hidden data found'.
"""

import math
import zlib

MIN_SAMPLES = 1000       # channel values needed before statistics mean much
P_SUSPICIOUS = 0.90      # upper-tail p-value at/above which we flag
# Sequential embedding writes the payload from the first sample on, so
# the test is also run over growing prefixes of the sample stream
# (the original Westfeld-Pfitzmann procedure); a high p-value over an
# early prefix that later collapses is the classic signature.
PREFIX_FRACTIONS = (0.1, 0.25, 0.5, 0.75, 1.0)
_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}  # PNG colour type -> channels


def _gammaincc(a, x):
    """Regularised upper incomplete gamma Q(a, x); chi-square survival."""
    if x < 0 or a <= 0:
        return 1.0
    if x == 0:
        return 1.0
    log_prefactor = -x + a * math.log(x) - math.lgamma(a)
    if x < a + 1:  # series for P(a, x), then Q = 1 - P
        term = total = 1.0 / a
        n = 1
        while n < 1000:
            term *= x / (a + n)
            total += term
            if abs(term) < abs(total) * 1e-12:
                break
            n += 1
        return max(0.0, min(1.0, 1.0 - total * math.exp(log_prefactor)))
    # continued fraction for Q(a, x) directly
    tiny = 1e-300
    b, c, d = x + 1 - a, 1.0 / tiny, 1.0 / (x + 1 - a)
    h = d
    for i in range(1, 1000):
        an = -i * (i - a)
        b += 2
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-12:
            break
    return max(0.0, min(1.0, math.exp(log_prefactor) * h))


def chi_square_pairs(values, _prefixes=True):
    """Chi-square pairs statistic over an iterable of byte values.

    Returns dict with sample count, pairs used, chi2, degrees of
    freedom, upper-tail p-value, LSB one-ratio, or None if there is
    too little data for the statistic to mean anything.
    """
    values = bytes(values)
    counts = [0] * 256
    total = 0
    ones = 0
    for value in values:
        counts[value] += 1
        total += 1
        ones += value & 1
    if total < MIN_SAMPLES:
        return None
    chi2 = 0.0
    pairs = 0
    for k in range(128):
        even, odd = counts[2 * k], counts[2 * k + 1]
        pair_total = even + odd
        if pair_total == 0:
            continue
        pairs += 1
        expected = pair_total / 2.0
        chi2 += (even - expected) ** 2 / expected
        chi2 += (odd - expected) ** 2 / expected
    if pairs < 2:
        return None
    df = pairs - 1
    stats = {
        "samples": total,
        "pairs": pairs,
        "chi2": round(chi2, 3),
        "degrees_of_freedom": df,
        "p_value": round(_gammaincc(df / 2.0, chi2 / 2.0), 6),
        "lsb_one_ratio": round(ones / total, 4),
        "prefix_p_values": {},
    }
    if _prefixes:
        materialised = values
        for fraction in PREFIX_FRACTIONS:
            count = int(total * fraction)
            if count < MIN_SAMPLES:
                continue
            sub = chi_square_pairs(materialised[:count], _prefixes=False)
            if sub is not None:
                stats["prefix_p_values"][str(fraction)] = sub["p_value"]
    return stats


def assess(stats):
    """Map chi-square stats to a plain-language indicator level."""
    if stats is None:
        return "insufficient data"
    if stats["p_value"] >= P_SUSPICIOUS:
        return "suspicious"
    if any(p >= 0.99 for p in stats.get("prefix_p_values", {}).values()):
        return "suspicious"
    return "no indicator"


# ------------------------------------------------------------ BMP pixels

def bmp_channel_values(data, bmp_info):
    """Channel bytes of an uncompressed 24/32 bpp BMP, padding excluded.

    The alpha byte of 32 bpp pixels is excluded: it is usually a
    constant 0xFF, which would skew the pair frequencies.
    Returns (values or None, note).
    """
    if not bmp_info or bmp_info.get("dib_size", 0) < 40:
        return None, "BMP DIB header too old/small to parse pixels"
    bpp = bmp_info.get("bpp")
    if bpp not in (24, 32):
        return None, "BMP bit depth %s not supported (24/32 only)" % bpp
    if bmp_info.get("compression") != 0:
        return None, "compressed BMP not supported"
    width = abs(bmp_info["width"])
    height = abs(bmp_info["height"])
    offset = bmp_info["data_offset"]
    bytes_per_pixel = bpp // 8
    row_size = ((bpp * width + 31) // 32) * 4  # rows padded to 4 bytes
    values = bytearray()
    for row in range(height):
        start = offset + row * row_size
        line = data[start:start + width * bytes_per_pixel]
        if len(line) < width * bytes_per_pixel:
            break
        if bpp == 24:
            values += line
        else:
            for i in range(0, len(line), 4):
                values += line[i:i + 3]  # B, G, R; skip alpha
    if not values:
        return None, "no BMP pixel data readable"
    return bytes(values), "BMP %d bpp pixel channels" % bpp


# ------------------------------------------------------------ PNG pixels

def png_channel_values(ihdr, idat):
    """Decode 8-bit non-interlaced PNG scanlines via stdlib zlib.

    Supported colour types: 0 (greyscale), 2 (RGB), 4 (grey+alpha),
    6 (RGBA); alpha channels are excluded from the sample set.
    Palette images (type 3) are excluded on purpose: palette indices
    are labels, not intensities, so pair frequencies over indices do
    not carry the same statistical meaning.
    Returns (values or None, note).
    """
    if not ihdr:
        return None, "no PNG IHDR parsed"
    color_type = ihdr["color_type"]
    if ihdr["bit_depth"] != 8:
        return None, "PNG bit depth %d not supported (8 only)" \
            % ihdr["bit_depth"]
    if color_type not in (0, 2, 4, 6):
        return None, "PNG colour type %d not supported " \
            "(0/2/4/6 only; palette indices excluded)" % color_type
    if ihdr["interlace"] != 0:
        return None, "interlaced PNG not supported"
    channels = _CHANNELS[color_type]
    width, height = ihdr["width"], ihdr["height"]
    stride = width * channels
    try:
        raw = zlib.decompress(idat)
    except zlib.error:
        return None, "PNG IDAT stream does not decompress"
    if len(raw) < height * (stride + 1):
        return None, "PNG pixel data truncated"
    values = bytearray()
    previous = bytearray(stride)
    pos = 0
    for _row in range(height):
        filter_type = raw[pos]
        line = bytearray(raw[pos + 1:pos + 1 + stride])
        pos += stride + 1
        _unfilter(line, previous, channels, filter_type)
        previous = line
        if color_type in (4, 6):  # drop alpha channel
            keep = channels - 1
            for i in range(0, stride, channels):
                values += line[i:i + keep]
        else:
            values += line
    return bytes(values), "PNG colour type %d pixel channels" % color_type


def _unfilter(line, previous, bpp, filter_type):
    """Reverse one PNG scanline filter in place (RFC 2083 section 6)."""
    if filter_type == 0:
        return
    if filter_type == 1:  # Sub
        for i in range(bpp, len(line)):
            line[i] = (line[i] + line[i - bpp]) & 0xFF
    elif filter_type == 2:  # Up
        for i in range(len(line)):
            line[i] = (line[i] + previous[i]) & 0xFF
    elif filter_type == 3:  # Average
        for i in range(len(line)):
            left = line[i - bpp] if i >= bpp else 0
            line[i] = (line[i] + ((left + previous[i]) // 2)) & 0xFF
    elif filter_type == 4:  # Paeth
        for i in range(len(line)):
            a = line[i - bpp] if i >= bpp else 0
            b = previous[i]
            c = previous[i - bpp] if i >= bpp else 0
            p = a + b - c
            pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
            predictor = a if (pa <= pb and pa <= pc) else \
                (b if pb <= pc else c)
            line[i] = (line[i] + predictor) & 0xFF
    # Unknown filter types are left as-is; the statistics degrade
    # gracefully and the CRC check reports structural damage separately.
