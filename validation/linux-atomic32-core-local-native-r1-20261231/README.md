# Atomic32 core: actual local native campaign and complete evidence capsule

This capsule preserves one completed local campaign for the 23 HIA atomic32 core interfaces. The unchanged Linux C reference and HIA libraries were actually called on owned, aligned ordinary x86-64 RAM. The campaign returned exit 0 after all 13 component commands; the original reports and the independent component readers accepted the correct implementation and rejected both intentionally incorrect implementations.

## Actual results

| Variant | Original native report | HIA returns | Linux C returns | Independent readback |
| --- | --- | ---: | ---: | --- |
| correct | PASS | 64,547 | 61,423 | PASS |
| fetch-add-returns-new | FAIL | 1 | 1 | CONTROL_REJECTED_PASS |
| try-cmpxchg-drops-expected | FAIL | 2 | 2 | CONTROL_REJECTED_PASS |
| total | campaign accepted | 64,550 | 61,426 | PASS |

The correct campaign completed 8,146 sequential cases, 26 eight-thread trials and 64 two-thread mixed set/RMW trials. These cover full 32-bit values, signed and wrap boundaries, exact 4-byte counter and private expected-slot updates, complete surrounding pages, fetch-return multisets, exchange tokens, CAS competition and mixed set/RMW outcomes. HIA and C external retry counts are recorded independently; differing totals are expected. Counts represent calls that actually returned, not planned loop counts or hidden CAS instructions.

The campaign performed six HIA compilations, three C-reference compilations and six -O/-OO source/build/native entry-point refusals. Every refusal occurred before the requested output directory existed. It reused the previously qualified CAS32 provider through its read-only validator: zero new provider qualification, bootstrap, provider-native or guest executions occurred.

Both incorrect-source reports remain FAIL. The first control fails on its first fetch-add call because it returns the new value. The second fails on its second call because failed try-cmpxchg omits the private expected-slot update. The reader checked the complete original failure pages, exact first failure and actual 1/1 and 2/2 return counts. A separate summary records expected control rejection without rewriting those reports.

## Frozen inputs and original records

The exact 19-source freeze is retained at observations/source-freeze.json:
SHA256 21de00dd7d3ed89c8270415519191a70d1b6a5467fb96ffc4f26d1f95f8b1b79,
Git blob 5a6a6671febb7ebdaa5994bb8834be7b587f05d0.

The reviewed local runner is Git blob de641e891771282e980f8e6f17cc749b57aadcde, 28,452 bytes, SHA256 3a32ee509af4c7b008829df4732e353527da1bcb4580b7d032d16be2487f90ee. It consumes the original native driver and the unchanged atomic32 CI reader, including both full-page negative controls.

The reused provider profile is hepta.hia.program.kcas32.v1. Its compiler is 875,055 bytes with SHA256 cf241525bbb6aee70e9ed0bd51efaed133abae8df6c412a2418b23ad1ff27c05. The original qualification report SHA256 is 28c591f7e81a72615fb629f32099f9376557676a047623236411fd3fb0deaad7. The entire provider was frozen with original modes and validated; a bare compiler executable was not used as a substitute.

The archive retains campaign/operation.json (1,526,836 bytes, SHA256 404c23f0e893ed3097935c8689289bd3b5f14c01a258df77f7acb0d35898679b) and all original component reports, commands, streams, statuses, worker records, raw cases, complete pages, compiled objects, shared libraries, library text, headers, shims, provider copies and source snapshots.

observations/campaign/readback.json is the actual component readback report (16,667 bytes, SHA256 3658007867e185c726413ba80517f7df0dc1e0771c492821fc95f9ff7250cc1c). observations/observation-summary.json is explicitly a derived observation summary, not a replacement for any original report. All large original reports remain complete inside the archive.

## Complete archive and modes

The archive is 5,812,904 bytes with SHA256 aa7aab3341f21daba11bf3bd452f1077959c6029552404e16d16abf5ec1ff739. Six ordered parts preserve every original archive byte. The first five parts are 1,048,560 bytes each; the last is 570,104 bytes.

The original index has 13,583 members: 12,908 regular files and 675 directories, with 268,526,789 bytes of regular-file payload. Every member's mode, size and bytes were read back. The archive root mode is 0755. These are transport inventories, not percentages of Linux functionality.

archive-index.json.xz preserves the complete original 3,713,757-byte JSON index, whose SHA256 is bd87a151978f630028f07270eeacbec257cc2b0f377d2787360725366ee92d30. The compressed index is 80,540 bytes with SHA256 446f010fccf27335ed52afda64ba3dafcfb61ae5a31bff39005e1578811facaa. A duplicate uncompressed index and duplicate full archive are not stored alongside the parts.

The original 2,842-byte production mode-preserving archiver was used unchanged (SHA256 15804a332281161c531e8d9f8fd9f286445b9456680f68c51e0766b35f4a0092). Its original successful command, stdout, stderr and outer terminal record are preserved.

## Reassemble and verify without executing retained programs

From this capsule directory, with a fresh output path:

```sh
/usr/bin/python3 -I -S -B restore_capsule.py --capsule . --output /tmp/atomic32-capsule-readback-new
```

The helper verifies the fixed capsule and original strict reader, reassembles the six parts, checks the whole archive, decompresses the complete original index, rejects malformed or duplicate JSON and unsafe member layouts, and uses the original strict visit_archive routine to check all member bytes and modes plus complete TAR/XZ stream termination. It does not extract member files, load generated code, call a compiler or execute retained programs.

This exact helper was actually run successfully. data-readback-r1/report.json records that independent pure-data PASS. The original strict reader is retained unmodified as strict_archive_reader.py: 23,305 bytes, SHA256 8d22196a3d3f90047221f707fd203f5b71d9e33024d4914c9e88b590903ed57a, originating from tools/restore_hia_runtime105_checkpoint_v1.py at commit b8dd79cc6c2f91ff1b46644b204bcc1362bc8723. Only its data-reading API was used; no checkpoint-selection CLI or historical execution was repeated.

Component reports retain their original absolute input paths and tool identities. Replaying a component-specific reader requires that recorded layout or an explicitly reviewed relocation procedure. The portable capsule helper checks the archive independently of those historical absolute paths.

## Transport and scope

The first attempt to read a whole archive part as base64 exceeded a local tool text limit. The length check rejected that truncated transport before any Git write. transport-events.json preserves this observation. Smaller immutable byte slices were then joined; every uploaded binary blob's returned Git SHA matched the precomputed whole-part identity. Text sidecars were fetched again from Git and compared byte for byte. Binary Git creation identity and local full archive readback are distinct recorded checks.

No subject was rerun during packaging, transport or data readback. No source changed after this campaign.

This is a component qualification for these 23 interfaces, exact 4-byte owned counters and private expected slots, and the stated x86-64 ordinary-memory concurrency cases. It does not establish full Linux replacement, LKMM coverage, arbitrary architecture behavior, NMI safety, kernel integration or default-runtime adoption. Full Linux acceptance remains HOLD.
