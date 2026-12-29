"""stego-hunter command line interface.

Static analysis only: files are read as bytes and parsed, never
executed, rendered, or handed to another program. Hidden payloads are
reported by offset and size; nothing is carved to disk unless
--extract-dir is given explicitly.
"""

import argparse
import json
import os
import sys

from . import __version__
from .analyze import analyze_bytes

MAX_FILE_BYTES = 256 * 1024 * 1024


def _bounded_int(low, high, name):
    def parse(value):
        try:
            number = int(value)
        except ValueError:
            raise argparse.ArgumentTypeError("%s must be an integer" % name)
        if not low <= number <= high:
            raise argparse.ArgumentTypeError(
                "%s must be between %d and %d" % (name, low, high))
        return number
    return parse


def build_parser():
    parser = argparse.ArgumentParser(
        prog="stego-hunter",
        description="Static hidden-data finder for files and images: "
        "appended data after image end markers, embedded archive/"
        "executable signatures, metadata, flagged strings, LSB "
        "steganography statistics, and polyglot detection. Files are "
        "parsed as bytes and never executed.",
        epilog="examples:\n"
        "  stego-hunter photo.png\n"
        "  stego-hunter scan photo.png picture.jpg document.pdf\n"
        "  stego-hunter --json suspicious.gif\n"
        "  stego-hunter --strings --min-string 8 image.bmp\n"
        "  stego-hunter --extract-dir carved/ photo.png\n"
        "\n"
        "exit codes: 0 scan completed, 1 runtime error (unreadable "
        "file), 2 usage error.\n"
        "A 'clean' verdict means no indicators were found by these "
        "detectors, not that a file is proven free of hidden data.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--version", action="version",
                        version="stego-hunter %s" % __version__)
    parser.add_argument(
        "files", nargs="+", metavar="FILE",
        help="file(s) to scan; a leading 'scan' word is optional")
    parser.add_argument(
        "--json", action="store_true",
        help="print the full report as JSON")
    parser.add_argument(
        "--min-string", type=_bounded_int(4, 64, "min-string"), default=6,
        help="minimum printable-string length, 4-64 (default: 6)")
    parser.add_argument(
        "--strings", action="store_true",
        help="also list every extracted string (first 500)")
    parser.add_argument(
        "--extract-dir", metavar="DIR", default=None,
        help="carve appended (overlay) bytes into DIR; treat carved "
        "files as untrusted and never execute them")
    return parser


def _print_report(report, show_strings):
    print("file    : %s" % report["file"])
    print("size    : %d bytes" % report["size"])
    print("type    : %s" % report["detected_type_label"])
    print("sha256  : %s" % report["sha256"])
    print("verdict : %s" % report["verdict"].upper())
    if report["polyglot"]:
        print("polyglot: %s" % " + ".join(report["polyglot"]["labels"]))
    if report["findings"]:
        print("")
        print("findings:")
        for finding in report["findings"]:
            where = ""
            if "offset" in finding:
                where = " @ offset %d" % finding["offset"]
            print("  [%s] %s%s: %s" % (finding["severity"],
                                       finding["detector"], where,
                                       finding["detail"]))
    if report["metadata"]:
        print("")
        print("metadata:")
        for entry in report["metadata"]:
            print("  %s %s: %s" % (entry["source"], entry["key"],
                                   entry["value"]))
    lsb = report["lsb"]
    if lsb:
        print("")
        if not lsb["applicable"]:
            print("lsb analysis: not applicable (%s)" % lsb["note"])
        elif lsb["stats"] is None:
            print("lsb analysis: insufficient data (%s; need at least "
                  "1000 channel values)" % lsb["note"])
        else:
            stats = lsb["stats"]
            print("lsb analysis: %s" % lsb["note"])
            print("  samples %d, chi-square %.2f, df %d, p-value %.4f, "
                  "LSB one-ratio %.3f"
                  % (stats["samples"], stats["chi2"],
                     stats["degrees_of_freedom"], stats["p_value"],
                     stats["lsb_one_ratio"]))
            if stats.get("prefix_p_values"):
                print("  prefix p-values: %s" % ", ".join(
                    "%d%%=%.4f" % (float(frac) * 100, p)
                    for frac, p in stats["prefix_p_values"].items()))
            print("  indicator: %s (heuristic; see README methodology)"
                  % lsb["indicator"])
    strings = report["strings"]
    print("")
    print("strings: %d printable (min length %d), %d flagged"
          % (strings["total"], strings["min_length"],
             strings["flagged_total"]))
    for entry in strings["flagged"][:20]:
        print("  [%s] @ offset %d (%s, %d chars, entropy %.2f): %s"
              % (", ".join(entry["flags"]), entry["offset"],
                 entry["encoding"], entry["length"], entry["entropy"],
                 entry["text"]))
    if show_strings:
        for entry in strings.get("all", []):
            print("  @ offset %d (%s): %s"
                  % (entry["offset"], entry["encoding"], entry["text"]))
        if strings.get("all_truncated"):
            print("  ... string list truncated at 500")


def _extract_appended(path, data, report, extract_dir):
    """Carve overlay bytes; returns the written path or None."""
    appended = report["appended"]
    if not appended or appended["padding_only"]:
        return None
    os.makedirs(extract_dir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(path))[0] or "file"
    stem = "".join(c if c.isalnum() or c in "-_" else "_" for c in stem)
    name = "%s.appended.%s" % (stem, appended["extension"])
    target = os.path.join(extract_dir, name)
    counter = 1
    while os.path.exists(target):
        target = os.path.join(
            extract_dir, "%s.appended-%d.%s"
            % (stem, counter, appended["extension"]))
        counter += 1
    with open(target, "wb") as handle:
        handle.write(data[appended["offset"]:])
    return target


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "scan":
        argv = argv[1:]
        if not argv:
            build_parser().print_usage(sys.stderr)
            print("stego-hunter: error: scan needs at least one FILE",
                  file=sys.stderr)
            return 2
    parser = build_parser()
    args = parser.parse_args(argv)

    reports = []
    exit_code = 0
    for path in args.files:
        try:
            if os.path.isdir(path):
                raise IsADirectoryError("is a directory, not a file")
            size = os.path.getsize(path)
            if size > MAX_FILE_BYTES:
                raise ValueError(
                    "file is %d bytes; limit is %d" % (size,
                                                       MAX_FILE_BYTES))
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError as exc:
            print("error: cannot read %s: %s"
                  % (path, exc.strerror or exc), file=sys.stderr)
            exit_code = 1
            continue
        except ValueError as exc:
            print("error: %s: %s" % (path, exc), file=sys.stderr)
            exit_code = 1
            continue
        report = analyze_bytes(data, name=path,
                               min_string=args.min_string,
                               include_strings=args.strings)
        if args.extract_dir:
            try:
                carved = _extract_appended(path, data, report,
                                           args.extract_dir)
            except OSError as exc:
                print("error: cannot write to %s: %s"
                      % (args.extract_dir, exc.strerror or exc),
                      file=sys.stderr)
                carved = None
                exit_code = 1
            if carved:
                report["extracted_to"] = carved
                print("warning: carved appended data to %s; treat it "
                      "as untrusted, do not execute it" % carved,
                      file=sys.stderr)
        reports.append(report)

    if args.json:
        print(json.dumps(reports if len(reports) != 1 else reports[0],
                         indent=2))
    else:
        for index, report in enumerate(reports):
            if index:
                print("")
            _print_report(report, args.strings)
            if "extracted_to" in report:
                print("")
                print("extracted appended data to: %s"
                      % report["extracted_to"])
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
