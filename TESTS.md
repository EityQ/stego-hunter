# Tests — stego-hunter

Every test case in this repository, listed so anyone can see exactly what is verified. No test uses personal data: fixtures are synthetic or generated locally.

Run them yourself:

```bash
python3 -m unittest discover -s tests -t .
```

**60 tests total.**

## tests.test_cli.CliTests

- `test_bad_min_string_is_usage_error`
- `test_directory_is_runtime_error`
- `test_extract_dir_carves_appended_only`
- `test_extract_dir_writes_nothing_for_clean_file`
- `test_hidden_data_reported`
- `test_json_multiple_files_is_list`
- `test_json_output_parseable`
- `test_missing_file_exit_1_no_traceback`
- `test_scan_clean_file_exit_0`
- `test_scan_subcommand_optional`
- `test_strings_flag_lists_strings`

## tests.test_detectors.LsbTests

- `test_bmp_lsb_end_to_end`
- `test_png_lsb_end_to_end`
- `test_png_palette_not_applicable`
- `test_png_unfilter_sub_and_up`
- `test_randomised_lsb_flagged_suspicious`
- `test_skewed_lsb_no_indicator`
- `test_small_png_insufficient_lsb_data`
- `test_too_few_samples_returns_none`

## tests.test_detectors.SignatureTests

- `test_bare_mz_not_identified_as_pe`
- `test_embedded_elf_and_gzip_and_7z`
- `test_embedded_pe_requires_pe_signature`
- `test_embedded_zip_validated_high_confidence`
- `test_fake_zip_signature_low_confidence`
- `test_identify_primary_types`

## tests.test_detectors.StringsTests

- `test_ascii_and_utf16_extraction`
- `test_base64_flag`
- `test_hex_not_flagged_as_base64`
- `test_high_entropy_flag_and_plain_text_not`
- `test_long_base64_string_makes_file_suspicious`
- `test_min_length_respected`
- `test_url_flag`

## tests.test_detectors.VerdictTests

- `test_clean_png_verdict`
- `test_embedded_pe_inside_png_is_hidden`
- `test_empty_file`
- `test_gps_presence_is_info_only`
- `test_jpeg_with_appended_text_is_hidden`
- `test_metadata_reported_without_raising_verdict`
- `test_padding_only_overlay_is_suspicious_not_hidden`
- `test_pdf_with_appended_zip_is_polyglot`
- `test_plain_zip_is_not_flagged_for_own_signatures`
- `test_png_with_appended_zip_is_hidden_and_polyglot`
- `test_sha256_and_size_present`

## tests.test_formats.GifBmpPdfTests

- `test_bmp_declared_size`
- `test_gif_appended_after_trailer`
- `test_gif_trailer_and_comment`
- `test_pdf_metadata_escapes_and_utf16_hex`
- `test_pdf_metadata_extracted`

## tests.test_formats.JpegTests

- `test_clean_jpeg_logical_end`
- `test_exif_fields_extracted`
- `test_exif_gps_presence_flagged`
- `test_exif_thumbnail_eoi_ignored`
- `test_jpeg_comment_extracted`
- `test_stuffed_ff00_in_scan_not_eoi`

## tests.test_formats.PngTests

- `test_clean_png_logical_end_is_file_end`
- `test_png_crc_mismatch_reported`
- `test_png_itxt_chunk_extracted`
- `test_png_text_chunk_extracted`
- `test_png_ztxt_chunk_decompressed`
- `test_truncated_png_reports_problem`
