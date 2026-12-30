<div align="center">

# stego-hunter

**Static hidden-data finder for files and images: appended overlays, embedded archives and executables, metadata, flagged strings, LSB steganography statistics, and polyglots.**

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/Dependencies-none-2EA44F?style=flat-square)
![Tests](https://img.shields.io/badge/Tests-60%2F60%20passing-2EA44F?style=flat-square)
![License](https://img.shields.io/badge/License-MIT-58A6FF?style=flat-square)

</div>

stego-hunter inspects a file's bytes for data that should not be
there: a ZIP archive appended after a PNG's end marker, an executable
embedded inside an image, text chunks and EXIF fields carrying more
than they should, encoded-looking strings, and statistical traces of
least-significant-bit (LSB) steganography. It is a triage tool for
CTFs, incident response, and checking files before you trust or share
them.

Analysis is purely static. Files are read as bytes and parsed by
hand-written format parsers; nothing is executed, rendered, or handed
to another program, and hidden payloads are reported by offset and
size only. Carving appended bytes to disk happens solely when you
pass `--extract-dir` explicitly. Pure Python standard library,
nothing to install.

## Overview

Every scan produces a per-file report with a SHA-256 hash, the
detected type (by magic bytes, not extension), a findings list with
offsets, extracted metadata, LSB statistics where applicable, a
strings summary, and one of three verdicts:

- **hidden data found** — bytes exist where the primary format says
  the file should have ended, a structurally validated archive or
  executable is embedded in a non-container file, or the file is a
  polyglot (identifiable as more than one type).
- **suspicious** — heuristic indicators only: LSB statistics, long
  base64-looking strings, structural damage, padding-only overlays,
  or embedded signatures inside a container format that may embed
  objects legitimately.
- **clean** — no indicators found by these detectors. That is
  absence of evidence, not proof that nothing is hidden; see the
  honest limits in the methodology.

## Methodology

Each detector below states what it measures, the threshold it uses,
and its false-positive profile. Severity is assigned per finding, and
the verdict is the strongest severity present.

### 1. Appended data (overlay) detection

The primary format is parsed structurally to find its *logical end
of file*, and any bytes past that point are an overlay:

- **PNG** — chunks are walked by length field to the `IEND` chunk;
  chunk CRCs are verified along the way (a CRC mismatch is reported
  as structural damage).
- **JPEG** — marker segments are walked by length field to the real
  end-of-image marker (`FF D9`). Entropy-coded scan data after SOS
  is skipped honouring `FF 00` byte stuffing and RSTn restart
  markers, and segment bodies are skipped by length, so the `FF D9`
  inside an EXIF thumbnail or inside compressed scan data is never
  mistaken for the end of the image. A naive raw search for `FF D9`
  gets both of those wrong.
- **GIF** — blocks (extensions, image descriptors, sub-block chains)
  are walked to the `0x3B` trailer.
- **BMP** — the declared file-size field in the header.
- **PDF** — the final `%%EOF` marker.

Overlay content is identified by magic bytes and reported with
offset, size, and type. A non-padding overlay is a *hidden* finding:
no conforming encoder writes bytes there. An overlay of only NUL /
whitespace padding is downgraded to *suspicious*, because some
toolchains pad files to block boundaries. Known benign cause: a few
camera and editor workflows append preview data after JPEG EOI; the
finding is still factually correct, and the identified content type
tells you whether it matters.

### 2. Embedded signature scanning (file carving)

The full byte stream is searched for the magic bytes of ZIP
(`PK\x03\x04`, `PK\x05\x06`, `PK\x07\x08`), RAR, 7z, gzip, PDF, PE
(`MZ`), and ELF at non-zero offsets. A bare magic match is weak
evidence — short magics occur by chance inside compressed or
encrypted data — so candidates are validated against the structure
that follows the magic and carry an explicit confidence:

- **ZIP** — local-file header fields must be plausible (known
  compression method, sane filename length, printable entry name,
  which is reported).
- **PE** — a bare `MZ` is never reported. The DOS header's `e_lfanew`
  field must point at a real `PE\0\0` signature.
- **ELF** — class, data-encoding, and version bytes must be valid.
- **gzip** — reserved flag bits must be zero (RFC 1952); **PDF** — a
  plausible `x.y` version must follow the header.
- **RAR / 7z** — 7–8 byte magics; a match alone is high confidence.

Unvalidated (low-confidence) matches are listed as information only.
Validated signatures inside a non-container file (an image, say) are
*hidden* findings. Inside a container format (ZIP, RAR, 7z, gzip,
PDF, PE, ELF) they are only *suspicious*, because those formats embed
objects legitimately — PDF attachments, PE resources, nested
archives. The list is capped at 100 entries.

### 3. Polyglot detection

A file is labelled a polyglot when its overlay content is itself an
identifiable different type — the classic image+ZIP construction,
where an image decoder stops at its end marker while a ZIP reader
locates the end-of-central-directory record at the end of the file.
Both parsers accept the same file, which is exactly what makes
polyglots useful for smuggling. A validated signature buried
mid-file without an overlay is reported as embedded data, not as a
polyglot, because that alone does not prove the file parses as the
second type.

### 4. Metadata extraction

Metadata is reported for triage and never raises the verdict by
itself:

- **PNG** `tEXt` / `zTXt` / `iTXt` text chunks (compressed variants
  are decompressed with a size cap).
- **JPEG** EXIF basics from the APP1 TIFF structure — Make, Model,
  Software, DateTime, DateTimeOriginal, ImageDescription, Artist —
  plus COM comment segments. Presence of a GPS IFD is flagged as a
  privacy consideration; coordinates are deliberately not read.
- **GIF** comment extensions.
- **PDF** document-info dictionary strings (Title, Author,
  Producer, Creator, dates, Subject, Keywords), including literal
  string escapes and UTF-16BE hex strings. Metadata inside
  compressed object streams or XMP packets is out of scope.

False-positive profile: metadata is usually legitimate. It becomes
interesting when it contradicts the file's story — a "screenshot"
whose Software field names an editor, a comment chunk carrying a
long encoded blob (which detector 5 will also flag).

### 5. Printable strings with suspicious-content flags

ASCII and UTF-16LE printable runs (minimum length 6 by default,
`--min-string` to change) are extracted with offsets, in the spirit
of the Unix `strings` utility. Three heuristic flags are applied:

- **url** — contains an `http(s)://` URL. Information only; URLs are
  routine in metadata.
- **base64-looking** — contains a token of at least 40 characters
  from the base64 alphabet with mixed case and digits and Shannon
  entropy of at least 4.0 bits/character. Pure hex strings are
  excluded (hashes and IDs are not payloads). A base64-looking
  string of 100+ characters raises the file to *suspicious*.
- **high-entropy** — at least 20 characters, no spaces, Shannon
  entropy at least 4.5 bits/character.

False-positive profile: XMP packets, ICC profiles, embedded fonts,
and software version strings routinely trigger these flags. They are
pointers for a human to look, not conclusions. Extracted strings can
also merge across structure boundaries (a text chunk running into
its CRC bytes), which is why the base64 check searches for a token
inside the string instead of requiring a whole-string match.

### 6. LSB steganography statistics (BMP and PNG)

Sequential LSB replacement embedding randomises the least
significant bit of each channel value, which drives the frequencies
of each value pair (2k, 2k+1) towards equality. The
Westfeld–Pfitzmann chi-square pairs test measures that equalisation:
under the embedding hypothesis the expected count of each pair
member is the pair average, and a chi-square statistic far below its
degrees of freedom (upper-tail p-value close to 1) is consistent
with randomised LSBs. The test runs over the full sample stream and
over growing prefixes (10/25/50/75/100%), because sequential
embedding writes the payload from the first sample on — a high
p-value over an early prefix that later collapses is the classic
signature. A file is flagged *suspicious* when the overall p-value
is at least 0.90, or any prefix p-value reaches 0.99. Fewer than
1000 channel values is reported as insufficient data rather than
guessed at.

Pixels are decoded with the standard library only. BMP support is
uncompressed 24/32 bpp (row padding and the alpha byte excluded).
PNG support is 8-bit, non-interlaced, colour types 0/2/4/6
(greyscale, RGB, grey+alpha, RGBA; alpha excluded), decoded by
inflating IDAT with `zlib` and reversing all five scanline filters.
Palette PNGs (colour type 3) are excluded on purpose: palette
indices are labels, not intensities, so pair frequencies over
indices do not carry the same statistical meaning.

False-positive and false-negative profile, stated plainly: this is
a heuristic indicator, never proof, which is why it can only raise
a file to *suspicious*. Naturally noisy photographs, dithering,
synthetic gradients (a perfectly smooth ramp has exactly equalised
pairs), and prior re-encoding can all produce anomalous statistics.
Conversely, scattered (non-sequential) embedding, LSB matching
instead of replacement, and low embedding rates of
compressed/encrypted payloads can evade the test entirely. A "no
indicator" result says nothing about those cases.

## Quick start

```bash
git clone https://github.com/EityQ/stego-hunter
cd stego-hunter

# Scan one file
python3 -m stego_hunter photo.png

# Scan several files (the 'scan' word is optional)
python3 -m stego_hunter scan photo.png picture.jpg document.pdf

# Machine-readable report
python3 -m stego_hunter --json suspicious.gif

# List every extracted string, longer minimum length
python3 -m stego_hunter --strings --min-string 8 image.bmp

# Carve appended overlay bytes for inspection (treat as untrusted)
python3 -m stego_hunter --extract-dir carved/ photo.png
```

No installation step is required; `pip install .` also works and
provides a `stego-hunter` command.

## Example output

A real run against a synthetic PNG (64×32, with a `Comment` text
chunk) with a ZIP archive containing `secret.txt` appended after the
`IEND` chunk:

```text
$ python3 -m stego_hunter photo.png
file    : photo.png
size    : 530 bytes
type    : PNG image
sha256  : 121c016b6b2b3e73505a3bcafb7cf4c87477806db13635a9323fce17573e12b4
verdict : HIDDEN DATA FOUND
polyglot: PNG image + ZIP archive

findings:
  [hidden] appended-data @ offset 374: 156 bytes appended after logical end of PNG image; content identified as ZIP archive
  [hidden] embedded-signature @ offset 374: ZIP archive signature (high confidence: local-file header for entry 'secret.txt'); validated signature inside PNG image
  [hidden] embedded-signature @ offset 508: ZIP archive signature (high confidence: end-of-central-directory record); validated signature inside PNG image
  [hidden] polyglot: file is identifiable as more than one type: PNG image + ZIP archive

metadata:
  PNG tEXt Comment: sunset at the lake

lsb analysis: PNG colour type 2 pixel channels
  samples 6144, chi-square 6144.00, df 99, p-value 0.0000, LSB one-ratio 0.000
  prefix p-values: 25%=0.0000, 50%=0.0000, 75%=0.0000, 100%=0.0000
  indicator: no indicator (heuristic; see README methodology)

strings: 4 printable (min length 6), 0 flagged
```

The same PNG without the appended ZIP reports `verdict : CLEAN`.

## Commands and flags

| Command / flag | What it does |
| --- | --- |
| `stego-hunter FILE...` | Scan one or more files |
| `stego-hunter scan FILE...` | Same, with the optional `scan` word |
| `--json` | Full report as JSON (object for one file, list for several) |
| `--min-string N` | Minimum printable-string length, 4–64 (default 6) |
| `--strings` | Also list every extracted string (first 500) |
| `--extract-dir DIR` | Carve appended overlay bytes into DIR |
| `--version` | Print version |

Exit codes: `0` scan completed (whatever the verdict), `1` runtime
error such as an unreadable file, `2` usage error. Files over
256 MiB are refused rather than loaded into memory.

## Legitimate uses and honest limits

Good uses: CTF steganography challenges, triaging suspicious
attachments, checking images before publishing them (metadata and
GPS presence), and learning how file formats and steganalysis work.

Read this before trusting a verdict:

- **Static only.** Nothing is executed or rendered, and payloads are
  never extracted unless you pass `--extract-dir`. Carved files are
  untrusted input — inspect them in isolation, never run them.
- **Clean is not proof.** Encrypted or compressed payloads,
  scattered LSB embedding, data hidden in format slack space this
  tool does not parse, and steganography in JPEG DCT coefficients
  are all outside these detectors.
- **Suspicious is not proof either.** The LSB test and string flags
  are heuristics with the false-positive profiles described above.
- **Format scope.** Overlay detection covers PNG, JPEG, GIF, BMP,
  and PDF logical ends; LSB statistics cover BMP and a defined
  subset of PNG (see methodology). Other formats still get
  signature scanning, strings, and type identification.
- **Metadata scope.** PDF metadata is read from the uncompressed
  info dictionary only; EXIF support is the common ASCII tags plus
  GPS presence, not a full EXIF dump.

## Tests

Full list of every test case: [TESTS.md](TESTS.md)

```bash
python3 -m unittest discover -s tests -t .
```

60/60 tests passing. Tests run fully offline; every fixture (PNG,
JPEG with EXIF, GIF, BMP, PDF, ZIP, PE) is generated synthetically in
code, including appended-archive polyglots and LSB-randomised pixel
data with known statistical properties.

## Project layout

```text
stego_hunter/
  signatures.py    magic-byte identification, embedded-signature scan
  formats.py       PNG/JPEG/GIF/BMP structural parsers, EXIF, PDF metadata
  strings_scan.py  printable strings, entropy, suspicious-content flags
  lsb.py           BMP/PNG pixel decoding, chi-square pairs analysis
  analyze.py       detector orchestration and verdict logic
  cli.py           command line interface
tests/
  fixtures.py      synthetic file builders
  test_formats.py
  test_detectors.py
  test_cli.py
```

## Roadmap

- JPEG DCT-coefficient steganalysis indicator (chi-square over
  quantised coefficient histograms)
- RS (regular/singular groups) analysis as a second LSB estimator
  with an embedding-rate estimate
- Slack-space checks: PNG ancillary-chunk inventory, JPEG APPn
  segment inventory, ZIP entry comment/extra-field inspection

Found a bug? DM `80qo` on Discord.

---

Built by EityQ. Discord: `80qo`
