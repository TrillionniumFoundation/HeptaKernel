# Owned-getcwd selection: complete preflight

The complete selection verifier passed against five actual compiled input reports. It retained all 64 VM objects and selected 13 owned-getcwd additions, for 77 objects. This is structural selection evidence; runtime qualification and guest qualification remain false and full Linux acceptance remains HOLD.

## Repair

The original activation owner uses the name stop_report both for a source-file receipt and for a native-object record. The selector previously treated every such record as a three-field file receipt. The repair recognizes native objects only under the original VM schema and the four exact standalone.stop_report paths listed in SUMMARY.json. It captures the original source, source copy, compiler, original object and renamed object; checks the fixed source/export and exact Boolean claims; and recomputes the original activation owner's complete native byte binding. All other report receipts still require precisely path, bytes and sha256. Existing original-owner and provider verifiers remain in place.

## Validation

- All 74 Python regression tests passed on ai395. Full stdout/stderr are retained. These tests use synthetic ELF inputs with mocked compiler provenance and claim no native execution credit.
- The current unmodified inspect_reports function then passed on all five actual reports below, including original provenance checks. Source identities and all retained input bytes were reread.
- selection.json is 2314806 bytes with SHA256 1ae3b739eb348d9b8ad236bb5d1c16710df64d832d7e2984264c5a2144c7a942. selection.json.gz is a lossless gzip archive of those exact bytes; the round trip was checked.
- report.json retains the operator preflight result. SUMMARY.json contains complete input paths and identities, source updates, exact scope and test receipts. The before/after files and source-patch.json preserve the precise code change.
- No underlying runtime archive is duplicated here. Its complete provenance remains referenced by the five original input reports and the structural selection record.

## Five actual inputs

| Input | Bytes | SHA256 |
| --- | ---: | --- |
| candidate | 120540 | 0d50ab31da08ae1081ae3d79d47cdae3b02377136199cee16a57830a37469a47 |
| ordinary | 735475 | dcaedffdb3a25359d2dd5da77e52162e00847c6552141d5b997371de0ad1cd3f |
| original | 2965625 | 87607f1ad5e1f4769547b2a531278c4f8e3c746b4be0e84a78b171ce372eafaa |
| transfer | 39070 | 41b7ea1d669e2f42bbe6a1c3856c89727c24a88a3e7a368a5792a2cc06206d77 |
| vm_frame | 84496 | ee9b490750a57d0e039744192af63aac6f18958133b656d1ee56740eea52e2d1 |
