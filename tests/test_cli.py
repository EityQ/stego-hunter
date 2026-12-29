import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from stego_hunter.cli import main
from tests import fixtures


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def write(self, name, data):
        path = os.path.join(self.tmp.name, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_scan_clean_file_exit_0(self):
        path = self.write("clean.png", fixtures.make_png())
        code, out, _err = self.run_cli([path])
        self.assertEqual(code, 0)
        self.assertIn("verdict : CLEAN", out)

    def test_scan_subcommand_optional(self):
        path = self.write("clean.png", fixtures.make_png())
        code, out, _err = self.run_cli(["scan", path])
        self.assertEqual(code, 0)
        self.assertIn("PNG image", out)

    def test_hidden_data_reported(self):
        path = self.write("evil.png",
                          fixtures.make_png() + fixtures.make_zip())
        code, out, _err = self.run_cli([path])
        self.assertEqual(code, 0)
        self.assertIn("HIDDEN DATA FOUND", out)
        self.assertIn("polyglot: PNG image + ZIP archive", out)

    def test_json_output_parseable(self):
        path = self.write("evil.png",
                          fixtures.make_png() + fixtures.make_zip())
        code, out, _err = self.run_cli(["--json", path])
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["verdict"], "hidden data found")
        self.assertEqual(report["appended"]["content_type"], "zip")

    def test_json_multiple_files_is_list(self):
        a = self.write("a.png", fixtures.make_png())
        b = self.write("b.gif", fixtures.make_gif())
        code, out, _err = self.run_cli(["--json", a, b])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)), 2)

    def test_missing_file_exit_1_no_traceback(self):
        code, _out, err = self.run_cli(
            [os.path.join(self.tmp.name, "nope.png")])
        self.assertEqual(code, 1)
        self.assertIn("error: cannot read", err)
        self.assertNotIn("Traceback", err)

    def test_directory_is_runtime_error(self):
        code, _out, err = self.run_cli([self.tmp.name])
        self.assertEqual(code, 1)
        self.assertIn("directory", err)

    def test_bad_min_string_is_usage_error(self):
        path = self.write("a.png", fixtures.make_png())
        with self.assertRaises(SystemExit) as caught:
            with redirect_stderr(io.StringIO()):
                main(["--min-string", "2", path])
        self.assertEqual(caught.exception.code, 2)

    def test_extract_dir_carves_appended_only(self):
        zip_bytes = fixtures.make_zip()
        path = self.write("evil.png", fixtures.make_png() + zip_bytes)
        out_dir = os.path.join(self.tmp.name, "carved")
        code, out, err = self.run_cli(["--extract-dir", out_dir, path])
        self.assertEqual(code, 0)
        carved = os.path.join(out_dir, "evil.appended.zip")
        self.assertTrue(os.path.exists(carved))
        with open(carved, "rb") as handle:
            self.assertEqual(handle.read(), zip_bytes)
        self.assertIn("untrusted", err)

    def test_extract_dir_writes_nothing_for_clean_file(self):
        path = self.write("clean.png", fixtures.make_png())
        out_dir = os.path.join(self.tmp.name, "carved")
        code, _out, _err = self.run_cli(["--extract-dir", out_dir, path])
        self.assertEqual(code, 0)
        self.assertFalse(os.path.exists(out_dir))

    def test_strings_flag_lists_strings(self):
        path = self.write("a.png", fixtures.make_png(
            text_chunks=[(b"tEXt", b"Comment\x00hello world string")]))
        code, out, _err = self.run_cli(["--strings", path])
        self.assertEqual(code, 0)
        self.assertIn("hello world string", out)


if __name__ == "__main__":
    unittest.main()
