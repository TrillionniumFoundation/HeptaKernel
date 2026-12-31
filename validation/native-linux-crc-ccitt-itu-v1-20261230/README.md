# Native CRC-CCITT and CRC-ITU-T execution

The existing four HIA exports completed native x86-64 execution and a separate
saved replay on 2026-12-30. The source bytes remain unchanged:
`0069422c07adb95d7216551358785a4b65668ecfedd3391d16c1bdbf7733fc07`.

| Phase | Completed HIA calls | Original-C calls |
| --- | ---: | ---: |
| Scalar byte updates | 397,712 | 397,712 |
| Bulk views and refusals | 944 | 904 |
| Retained streams and whole-input comparisons | 54 | 54 |
| Protected-page returns | 28 | 18 |
| Compiled incorrect-module controls | 4 | 0 |
| Total | 398,742 | 398,688 |

Two additional admitted reads on `PROT_NONE` pages raise the expected SIGSEGV.
They establish active page protection and are recorded separately from
completed calls. The 28 protected returns comprise ten empty calls, ten
full-width extent refusals and eight valid reads on read-only pages. Original
C is called for the ten empty and eight read-only cases.

For each checksum direction, the scalar campaign exhausts all 65,536 initial
CRC states on bytes 0, 0x96 and 255. It also checks all byte values for eight
raw-u64 initial CRCs and separate full-u64 byte-narrowing patterns. The model
uses the exact original Linux tables; the HIA implementation uses bit steps.

Every bulk and stream owner is checked immediately after HIA and after original
C. Saved observations contain the entire owner and its guards. Six retained
streams pass actual HIA and C results into their next calls independently and
finish with new whole-input comparisons. Exact schedules, complete owner bytes,
results and every unique incorrect module are checked again during saved replay.

Four separately compiled incorrect HIA modules change each direction's
polynomial or replace the nonempty `<=` extent admission with `<`. All four
produce a concrete wrong value. The correct HIA object and original-C library
are reused from their existing verified, repeated native builds. The largest
correct-export stack requirement is 9,040 / 65,536 bytes.

`complete-native-campaign.tar.gz` retains the final campaign, its complete
source snapshots and four incorrect builds, the original correct HIA build,
and the complete twice-compiled original-C build. Every regular archive member
was read back and checked against its original bytes, size and mode. The index
is `archive-members.json`; archive identity and all counts are in `summary.json`.
The unchanged campaign report is `report.json`; separate saved replay is
`saved-replay.json`.

Raw reports retain their actual execution paths and pinned external compiler
profile references. The initial passing execution before the final Make-output
default and immediate-owner-check improvements remains temporary work; this
retained final campaign binds the current harness and is the cited result.

The [qualification guide](../../docs/native-linux-crc-ccitt-itu-v1-qualification.md)
gives fresh and reused-build commands. Default runtime adoption, kernel caller
integration and whole-Linux acceptance remain separate.
