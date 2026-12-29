import struct
import unittest
import zlib

from stego_hunter import formats
from tests import fixtures


class PngTests(unittest.TestCase):
    def test_clean_png_logical_end_is_file_end(self):
        data = fixtures.make_png()
        parsed = formats.parse_png(data)
        self.assertEqual(parsed["logical_end"], len(data))
        self.assertEqual(parsed["problems"], [])

    def test_png_text_chunk_extracted(self):
        data = fixtures.make_png(
            text_chunks=[(b"tEXt", b"Comment\x00meet at noon")])
        parsed = formats.parse_png(data)
        self.assertEqual(parsed["metadata"][0]["key"], "Comment")
        self.assertEqual(parsed["metadata"][0]["value"], "meet at noon")

    def test_png_ztxt_chunk_decompressed(self):
        body = b"Note\x00\x00" + zlib.compress(b"compressed note")
        data = fixtures.make_png(text_chunks=[(b"zTXt", body)])
        parsed = formats.parse_png(data)
        self.assertEqual(parsed["metadata"][0]["value"], "compressed note")

    def test_png_itxt_chunk_extracted(self):
        body = b"Title\x00\x00\x00en\x00\x00" + "héllo".encode("utf-8")
        data = fixtures.make_png(text_chunks=[(b"iTXt", body)])
        parsed = formats.parse_png(data)
        self.assertEqual(parsed["metadata"][0]["value"], "héllo")

    def test_png_crc_mismatch_reported(self):
        data = bytearray(fixtures.make_png())
        data[20] ^= 0xFF  # inside IHDR body, breaks its CRC
        parsed = formats.parse_png(bytes(data))
        self.assertTrue(any("CRC" in p for p in parsed["problems"]))

    def test_truncated_png_reports_problem(self):
        data = fixtures.make_png()[:20]
        parsed = formats.parse_png(data)
        self.assertIsNone(parsed["logical_end"])
        self.assertTrue(parsed["problems"])


class JpegTests(unittest.TestCase):
    def test_clean_jpeg_logical_end(self):
        data = fixtures.make_jpeg()
        parsed = formats.parse_jpeg(data)
        self.assertEqual(parsed["logical_end"], len(data))

    def test_stuffed_ff00_in_scan_not_eoi(self):
        # scan contains FF00 stuffing and an RST0 marker before real EOI
        data = fixtures.make_jpeg(scan=b"\xff\x00\xff\xd0\x12\x34")
        parsed = formats.parse_jpeg(data)
        self.assertEqual(parsed["logical_end"], len(data))

    def test_exif_thumbnail_eoi_ignored(self):
        # A nested FFD9 inside the APP1 segment must not end the walk.
        exif = fixtures.make_exif() + b"\xff\xd8thumb\xff\xd9"
        data = fixtures.make_jpeg(exif=exif)
        parsed = formats.parse_jpeg(data)
        self.assertEqual(parsed["logical_end"], len(data))

    def test_exif_fields_extracted(self):
        data = fixtures.make_jpeg(exif=fixtures.make_exif())
        parsed = formats.parse_jpeg(data)
        values = {e["key"]: e["value"] for e in parsed["metadata"]}
        self.assertEqual(values["Make"], "TestCam")
        self.assertEqual(values["Model"], "Model X")
        self.assertEqual(values["Software"], "Editor 1.0")
        self.assertFalse(parsed["gps_present"])

    def test_exif_gps_presence_flagged(self):
        data = fixtures.make_jpeg(exif=fixtures.make_exif(gps=True))
        parsed = formats.parse_jpeg(data)
        self.assertTrue(parsed["gps_present"])

    def test_jpeg_comment_extracted(self):
        data = fixtures.make_jpeg(comment=b"hidden in plain sight")
        parsed = formats.parse_jpeg(data)
        self.assertEqual(parsed["metadata"][0]["value"],
                         "hidden in plain sight")


class GifBmpPdfTests(unittest.TestCase):
    def test_gif_trailer_and_comment(self):
        data = fixtures.make_gif(comment=b"gif comment here")
        parsed = formats.parse_gif(data)
        self.assertEqual(parsed["logical_end"], len(data))
        self.assertEqual(parsed["metadata"][0]["value"],
                         "gif comment here")

    def test_gif_appended_after_trailer(self):
        data = fixtures.make_gif() + b"EXTRA"
        parsed = formats.parse_gif(data)
        self.assertEqual(parsed["logical_end"], len(data) - 5)

    def test_bmp_declared_size(self):
        data = fixtures.make_bmp(2, 2, bytes(12))
        parsed = formats.parse_bmp(data)
        self.assertEqual(parsed["logical_end"], len(data))
        self.assertEqual(parsed["bmp"]["bpp"], 24)

    def test_pdf_metadata_extracted(self):
        entries = formats.parse_pdf_metadata(fixtures.make_pdf())
        values = {e["key"]: e["value"] for e in entries}
        self.assertEqual(values["Title"], "Quarterly Report")
        self.assertEqual(values["Author"], "Jane Doe")
        self.assertEqual(values["Producer"], "TestProducer 2.0")

    def test_pdf_metadata_escapes_and_utf16_hex(self):
        blob = "Secret".encode("utf-16-be")
        data = (b"%PDF-1.7\n<< /Title (a \\(b\\)) /Author <FEFF" +
                blob.hex().upper().encode() + b"> >>\n%%EOF\n")
        values = {e["key"]: e["value"]
                  for e in formats.parse_pdf_metadata(data)}
        self.assertEqual(values["Title"], "a (b)")
        self.assertEqual(values["Author"], "Secret")


if __name__ == "__main__":
    unittest.main()
