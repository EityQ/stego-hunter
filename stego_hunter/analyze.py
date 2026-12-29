"""Per-file analysis orchestration and verdict logic.

Verdicts, from strongest to weakest evidence:

- ``hidden data found``: bytes exist where the primary format says the
  file should have ended (appended data / overlay), or a structurally
  validated archive/executable is embedded inside a non-container
  file, or the file is a polyglot (valid as more than one type).
- ``suspicious``: heuristic indicators only - LSB statistics,
  long base64-looking or high-entropy strings, structural damage,
  padding-only overlay, or embedded signatures inside a container
  format that may legitimately embed objects.
- ``clean``: no indicators found. This is absence of evidence from
  these detectors, not proof that nothing is hidden.
"""

import hashlib

from . import formats, lsb, signatures, strings_scan

SEVERITY_ORDER = {"info": 0, "suspicious": 1, "hidden": 2}
_EXTENSIONS = {"zip": "zip", "rar": "rar", "7z": "7z", "gzip": "gz",
               "pdf": "pdf", "pe": "exe", "elf": "elf", "png": "png",
               "jpeg": "jpg", "gif": "gif", "bmp": "bmp"}


def _finding(detector, severity, detail, offset=None, size=None):
    finding = {"detector": detector, "severity": severity,
               "detail": detail}
    if offset is not None:
        finding["offset"] = offset
    if size is not None:
        finding["size"] = size
    return finding


def analyze_bytes(data, name="<bytes>", min_string=6, include_strings=False):
    """Run every detector over ``data`` and return a report dict."""
    primary = signatures.identify(data)
    findings = []
    metadata = []
    logical_end = None
    lsb_report = None

    if not data:
        findings.append(_finding("structure", "info", "file is empty"))
    parsed = {}
    if primary == "png":
        parsed = formats.parse_png(data)
        metadata = parsed["metadata"]
        logical_end = parsed["logical_end"]
        values, note = lsb.png_channel_values(parsed["ihdr"],
                                              parsed["idat"])
        lsb_report = _lsb_report(values, note)
    elif primary == "jpeg":
        parsed = formats.parse_jpeg(data)
        metadata = parsed["metadata"]
        logical_end = parsed["logical_end"]
        if parsed.get("gps_present"):
            findings.append(_finding(
                "metadata", "info",
                "EXIF GPS IFD present (coordinates not read); "
                "location metadata is a privacy consideration"))
    elif primary == "gif":
        parsed = formats.parse_gif(data)
        metadata = parsed["metadata"]
        logical_end = parsed["logical_end"]
    elif primary == "bmp":
        parsed = formats.parse_bmp(data)
        logical_end = parsed["logical_end"]
        values, note = lsb.bmp_channel_values(data, parsed.get("bmp"))
        lsb_report = _lsb_report(values, note)
    elif primary == "pdf":
        metadata = formats.parse_pdf_metadata(data)
        logical_end = _pdf_logical_end(data)
    for problem in parsed.get("problems", []):
        findings.append(_finding("structure", "suspicious", problem))

    appended = _appended_report(data, primary, logical_end, findings)
    embedded, truncated = signatures.scan_embedded(data)
    _embedded_findings(primary, embedded, truncated, findings)
    polyglot = _polyglot_report(primary, appended, embedded, findings)

    all_strings = strings_scan.extract_strings(data, min_string)
    flagged = [s for s in all_strings if s["flags"]]
    _string_findings(flagged, findings)

    if lsb_report and lsb_report["indicator"] == "suspicious":
        findings.append(_finding(
            "lsb-statistics", "suspicious",
            "LSB plane consistent with randomised embedding "
            "(chi-square pairs p=%.4f, %d samples); heuristic only - "
            "noisy or dithered images can produce this"
            % (lsb_report["stats"]["p_value"],
               lsb_report["stats"]["samples"])))

    verdict = _verdict(findings)
    report = {
        "file": name,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "detected_type": primary,
        "detected_type_label": signatures.TYPE_LABELS[primary],
        "verdict": verdict,
        "findings": findings,
        "metadata": metadata,
        "appended": appended,
        "embedded_signatures": embedded,
        "polyglot": polyglot,
        "lsb": lsb_report,
        "strings": {
            "min_length": min_string,
            "total": len(all_strings),
            "flagged": flagged[:50],
            "flagged_total": len(flagged),
        },
    }
    if include_strings:
        report["strings"]["all"] = all_strings[:500]
        report["strings"]["all_truncated"] = len(all_strings) > 500
    return report


def _lsb_report(values, note):
    if values is None:
        return {"applicable": False, "note": note,
                "indicator": "not applicable", "stats": None}
    stats = lsb.chi_square_pairs(values)
    return {"applicable": True, "note": note,
            "indicator": lsb.assess(stats), "stats": stats}


def _pdf_logical_end(data):
    marker = data.rfind(b"%%EOF")
    if marker < 0:
        return None
    end = marker + 5
    while end < len(data) and data[end:end + 1] in b"\r\n":
        end += 1
    return end


def _appended_report(data, primary, logical_end, findings):
    """Overlay detection: bytes after the format's logical end."""
    if logical_end is None or logical_end >= len(data):
        return None
    blob = data[logical_end:]
    content_type = signatures.identify(blob)
    # ZIP overlays often start with a local header; also check for an
    # end-of-central-directory record, the signature ZIP readers use.
    padding_only = all(b in (0x00, 0x09, 0x0A, 0x0D, 0x20) for b in blob)
    report = {
        "offset": logical_end,
        "size": len(blob),
        "content_type": content_type,
        "content_label": signatures.TYPE_LABELS[content_type],
        "padding_only": padding_only,
        "extension": _EXTENSIONS.get(content_type, "bin"),
    }
    if padding_only:
        findings.append(_finding(
            "appended-data", "suspicious",
            "%d bytes of whitespace/NUL padding after logical end of "
            "%s" % (len(blob), signatures.TYPE_LABELS[primary]),
            offset=logical_end, size=len(blob)))
    else:
        findings.append(_finding(
            "appended-data", "hidden",
            "%d bytes appended after logical end of %s; content "
            "identified as %s" % (len(blob),
                                  signatures.TYPE_LABELS[primary],
                                  report["content_label"]),
            offset=logical_end, size=len(blob)))
    return report


def _embedded_findings(primary, embedded, truncated, findings):
    container = primary in signatures.CONTAINER_TYPES
    for hit in embedded:
        if hit["type"] == primary:
            severity = "info"  # e.g. nested archive of the same type
            note = "same type as primary file"
        elif hit["confidence"] == "low":
            severity = "info"
            note = "unvalidated signature, likely coincidence in " \
                   "compressed data"
        elif container:
            severity = "suspicious"
            note = "container formats can embed objects legitimately; " \
                   "verify this is expected"
        else:
            severity = "hidden"
            note = "validated signature inside %s" % \
                signatures.TYPE_LABELS[primary]
        findings.append(_finding(
            "embedded-signature", severity,
            "%s signature (%s confidence: %s); %s"
            % (hit["label"], hit["confidence"], hit["detail"], note),
            offset=hit["offset"]))
    if truncated:
        findings.append(_finding(
            "embedded-signature", "info",
            "embedded-signature list truncated at %d entries"
            % signatures.MAX_EMBEDDED))


def _polyglot_report(primary, appended, embedded, findings):
    """A polyglot is valid/identifiable as more than one file type.

    Only appended (overlay) content earns the polyglot label: that is
    the construction other parsers actually accept (a ZIP reader
    locates the end-of-central-directory record at the end of an
    image+ZIP file, an image decoder stops at its own end marker).
    A validated signature buried mid-file is reported as embedded
    data, which is not by itself proof the file parses as that type.
    """
    types = []
    if appended and not appended["padding_only"] and \
            appended["content_type"] != "unknown" and \
            appended["content_type"] != primary:
        types.append(appended["content_type"])
    if not types or primary == "unknown":
        return None
    labels = [signatures.TYPE_LABELS[primary]] + \
        [signatures.TYPE_LABELS[t] for t in types]
    findings.append(_finding(
        "polyglot", "hidden",
        "file is identifiable as more than one type: %s"
        % " + ".join(labels)))
    return {"types": [primary] + types, "labels": labels}


def _string_findings(flagged, findings):
    strong = [s for s in flagged
              if "base64-looking" in s["flags"] and s["length"] >= 100]
    if strong:
        findings.append(_finding(
            "strings", "suspicious",
            "%d long base64-looking string(s), longest %d chars at "
            "offset %d; could be an encoded payload or legitimate "
            "embedded profile/metadata"
            % (len(strong), max(s["length"] for s in strong),
               strong[0]["offset"]),
            offset=strong[0]["offset"]))
    urls = [s for s in flagged if "url" in s["flags"]]
    if urls:
        findings.append(_finding(
            "strings", "info",
            "%d string(s) contain URLs (first at offset %d); common "
            "in metadata, listed for triage"
            % (len(urls), urls[0]["offset"]), offset=urls[0]["offset"]))


def _verdict(findings):
    worst = max((SEVERITY_ORDER[f["severity"]] for f in findings),
                default=0)
    if worst >= 2:
        return "hidden data found"
    if worst == 1:
        return "suspicious"
    return "clean"
