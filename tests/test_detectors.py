import base64
import os
import unittest

from stego_hunter import lsb, signatures, strings_scan
from stego_hunter.analyze import analyze_bytes
from tests import fixtures


class SignatureTests(unittest.TestCase):
    def test_identify_primary_types(self):
        self.assertEqual(signatures.identify(fixtures.make_png()), "png")
        self.assertEqual(signatures.identify(fixtures.make_jpeg()), "jpeg")
        self.assertEqual(signatures.identify(fixtures.make_gif()), "gif")
        self.assertEqual(signatures.identify(fixtures.make_pdf()), "pdf")
        self.assertEqual(signatures.identify(fixtures.make_zip()), "zip")
        self.assertEqual(signatures.identify(b"plain text here"), "unknown")

    def test_bare_mz_not_identified_as_pe(self):
        self.assertEqual(signatures.identify(b"MZ" + b"\x00" * 100),
                         "unknown")
        self.assertEqual(signatures.identify(fixtures.make_pe()), "pe")

    def test_embedded_zip_validated_high_confidence(self):
        data = fixtures.make_png() + fixtures.make_zip()
        hits, _trunc = signatures.scan_embedded(data)
        zip_hits = [h for h in hits if h["type"] == "zip"]
        self.assertTrue(zip_hits)
        self.assertEqual(zip_hits[0]["confidence"], "high")
        self.assertIn("note.txt", zip_hits[0]["detail"])

    def test_embedded_pe_requires_pe_signature(self):
        hits, _ = signatures.scan_embedded(b"\x00" * 10 + b"MZ" +
                                           b"\x00" * 100)
        self.assertEqual([h for h in hits if h["type"] == "pe"], [])
        hits, _ = signatures.scan_embedded(b"\x00" * 10 +
                                           fixtures.make_pe())
        self.assertEqual(len([h for h in hits if h["type"] == "pe"]), 1)

    def test_embedded_elf_and_gzip_and_7z(self):
        elf = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
        gzip_hdr = b"\x1f\x8b\x08\x00" + b"\x00" * 6
        seven = b"7z\xbc\xaf\x27\x1c\x00\x04"
        hits, _ = signatures.scan_embedded(b"XX" + elf + gzip_hdr + seven)
        types = {h["type"] for h in hits if h["confidence"] == "high"}
        self.assertEqual(types, {"elf", "gzip", "7z"})

    def test_fake_zip_signature_low_confidence(self):
        fake = b"PK\x03\x04" + b"\xff" * 40
        hits, _ = signatures.scan_embedded(b"XX" + fake)
        self.assertEqual(hits[0]["confidence"], "low")


class VerdictTests(unittest.TestCase):
    def test_clean_png_verdict(self):
        report = analyze_bytes(fixtures.make_png())
        self.assertEqual(report["verdict"], "clean")

    def test_png_with_appended_zip_is_hidden_and_polyglot(self):
        png = fixtures.make_png()
        report = analyze_bytes(png + fixtures.make_zip())
        self.assertEqual(report["verdict"], "hidden data found")
        self.assertEqual(report["appended"]["offset"], len(png))
        self.assertEqual(report["appended"]["content_type"], "zip")
        self.assertEqual(report["polyglot"]["types"], ["png", "zip"])

    def test_jpeg_with_appended_text_is_hidden(self):
        report = analyze_bytes(fixtures.make_jpeg() + b"secret message")
        self.assertEqual(report["verdict"], "hidden data found")
        self.assertEqual(report["appended"]["content_type"], "unknown")
        self.assertIsNone(report["polyglot"])

    def test_padding_only_overlay_is_suspicious_not_hidden(self):
        report = analyze_bytes(fixtures.make_png() + b"\x00" * 64)
        self.assertEqual(report["verdict"], "suspicious")
        self.assertTrue(report["appended"]["padding_only"])

    def test_embedded_pe_inside_png_is_hidden(self):
        png = fixtures.make_png(
            text_chunks=[(b"tEXt", b"X\x00" + fixtures.make_pe())])
        report = analyze_bytes(png)
        self.assertEqual(report["verdict"], "hidden data found")

    def test_pdf_with_appended_zip_is_polyglot(self):
        report = analyze_bytes(fixtures.make_pdf() + fixtures.make_zip())
        self.assertEqual(report["verdict"], "hidden data found")
        self.assertEqual(report["polyglot"]["types"], ["pdf", "zip"])

    def test_plain_zip_is_not_flagged_for_own_signatures(self):
        report = analyze_bytes(fixtures.make_zip())
        self.assertNotEqual(report["verdict"], "hidden data found")

    def test_metadata_reported_without_raising_verdict(self):
        png = fixtures.make_png(
            text_chunks=[(b"tEXt", b"Author\x00Jane")])
        report = analyze_bytes(png)
        self.assertEqual(report["verdict"], "clean")
        self.assertEqual(report["metadata"][0]["value"], "Jane")

    def test_gps_presence_is_info_only(self):
        data = fixtures.make_jpeg(exif=fixtures.make_exif(gps=True))
        report = analyze_bytes(data)
        self.assertEqual(report["verdict"], "clean")
        self.assertTrue(any(f["detector"] == "metadata"
                            for f in report["findings"]))

    def test_empty_file(self):
        report = analyze_bytes(b"")
        self.assertEqual(report["detected_type"], "unknown")
        self.assertEqual(report["verdict"], "clean")

    def test_sha256_and_size_present(self):
        data = fixtures.make_png()
        report = analyze_bytes(data)
        self.assertEqual(report["size"], len(data))
        self.assertEqual(len(report["sha256"]), 64)


class StringsTests(unittest.TestCase):
    def test_ascii_and_utf16_extraction(self):
        data = b"\x00\x01hello world\x00" + "wide string".encode("utf-16-le")
        found = strings_scan.extract_strings(data, 6)
        texts = [s["text"] for s in found]
        self.assertIn("hello world", texts)
        self.assertIn("wide string", texts)

    def test_min_length_respected(self):
        found = strings_scan.extract_strings(b"abc\x00abcdef", 6)
        self.assertEqual([s["text"] for s in found], ["abcdef"])

    def test_url_flag(self):
        self.assertIn("url", strings_scan.flag_string(
            "see https://example.com/path for details"))

    def test_base64_flag(self):
        blob = base64.b64encode(os.urandom(90)).decode()
        self.assertIn("base64-looking", strings_scan.flag_string(blob))

    def test_hex_not_flagged_as_base64(self):
        blob = "0123456789abcdef" * 6
        self.assertNotIn("base64-looking", strings_scan.flag_string(blob))

    def test_high_entropy_flag_and_plain_text_not(self):
        self.assertIn("high-entropy",
                      strings_scan.flag_string("aB3$xY9!qW7@zK2#mN8&pL4"))
        self.assertEqual(strings_scan.flag_string(
            "the quick brown fox jumps over"), [])

    def test_long_base64_string_makes_file_suspicious(self):
        blob = base64.b64encode(os.urandom(120)).decode()
        png = fixtures.make_png(
            text_chunks=[(b"tEXt", b"Data\x00" + blob.encode())])
        report = analyze_bytes(png)
        self.assertEqual(report["verdict"], "suspicious")


class LsbTests(unittest.TestCase):
    def test_randomised_lsb_flagged_suspicious(self):
        stats = lsb.chi_square_pairs(fixtures.noisy_values(6000))
        self.assertGreaterEqual(stats["p_value"], 0.90)
        self.assertEqual(lsb.assess(stats), "suspicious")

    def test_skewed_lsb_no_indicator(self):
        stats = lsb.chi_square_pairs(
            fixtures.noisy_values(6000, randomise_lsb=False))
        self.assertLess(stats["p_value"], 0.05)
        self.assertEqual(lsb.assess(stats), "no indicator")

    def test_too_few_samples_returns_none(self):
        self.assertIsNone(lsb.chi_square_pairs(bytes(100)))

    def test_bmp_lsb_end_to_end(self):
        width, height = 64, 32
        pixels = fixtures.noisy_values(width * height * 3)
        report = analyze_bytes(fixtures.make_bmp(width, height, pixels))
        self.assertEqual(report["lsb"]["indicator"], "suspicious")
        self.assertEqual(report["verdict"], "suspicious")

    def test_png_lsb_end_to_end(self):
        width, height = 64, 32
        values = fixtures.noisy_values(width * height * 3)
        rows = [values[r * width * 3:(r + 1) * width * 3]
                for r in range(height)]
        report = analyze_bytes(fixtures.make_png(width, height, 2, rows))
        self.assertEqual(report["lsb"]["indicator"], "suspicious")

    def test_png_palette_not_applicable(self):
        report = analyze_bytes(fixtures.make_png(color_type=3))
        self.assertFalse(report["lsb"]["applicable"])
        self.assertIn("palette", report["lsb"]["note"])

    def test_png_unfilter_sub_and_up(self):
        # Encode rows with Sub/Up filters manually and check decoding
        # recovers the original channel values.
        width, height = 8, 2
        rows = [bytes(range(0, 24)), bytes(range(50, 74))]
        sub = bytearray(rows[0])
        for i in range(len(sub) - 1, 2, -1):
            sub[i] = (sub[i] - sub[i - 3]) & 0xFF
        up = bytes((b - a) & 0xFF for a, b in zip(rows[0], rows[1]))
        import zlib as _zlib
        raw = b"\x01" + bytes(sub) + b"\x02" + up
        ihdr = {"width": width, "height": height, "bit_depth": 8,
                "color_type": 2, "interlace": 0}
        values, _note = lsb.png_channel_values(ihdr, _zlib.compress(raw))
        self.assertEqual(values, rows[0] + rows[1])

    def test_small_png_insufficient_lsb_data(self):
        report = analyze_bytes(fixtures.make_png(4, 4))
        self.assertEqual(report["lsb"]["indicator"], "insufficient data")
        self.assertEqual(report["verdict"], "clean")


if __name__ == "__main__":
    unittest.main()
