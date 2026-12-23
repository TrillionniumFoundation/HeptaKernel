# Typed regular read / pread64 independent models

This capsule preserves one successful source-only Python model run. It contains
no HIA compilation, ordinary subject execution, gate execution, privileged
transfer or guest. Root coordinates the separate HIA implementation.

## Actual scope

- The unique model job was 1a2a0c32376-d253-e91f on desktop. Its authoritative
  terminal status is exit 0, with complete 3,330-byte stdout and 1,258-byte stderr.
- Ten source tests passed. The main matrix has 689 full-buffer goldens. Thirty-six
  integer address boundary vectors and two lifecycle flows of 27 + 21 steps are
  separate checks; the flows include 23 new read/pread steps and 25 calls to
  retained Python models, not native setup.
- The three synthetic raw images use 1,024 / 2,048 / 4,096-byte filesystem blocks.
  Logical data is authored before non-contiguous physical allocation across two
  block groups. Direct, single, double and triple indirect paths, intermediate
  holes, cross-block reads and complete-preflight refusal are covered.
- Successful read modifies only the selected shared cursor/generation words;
  pread preserves the complete context. Goldens compare the complete 1,336,192
  context bytes and all 4,096 output bytes, including unchanged suffixes.
- Exact error precedence includes shape and complete owner binding, full-width
  nr, negative pread offset before FD, low32 FD, kind, full64 count and signed
  requested-end arithmetic. Empty/EOF requests do not admit an image; the
  generation exhaustion check follows successful metadata and mapping preflight.
- Five labeled synthetic wrong-observation controls reject suffix writes,
  missing generation publication, a pread cursor write, failed-prefix leakage
  and missing data copy. One additional wrong-payload control is separate.
  Eighteen explicit mocked model cases check that empty/EOF paths do not call
  inode admission. These controls are not native mutants.
- The process/native-load/source-write observer captured 22 actual project
  inputs. All 348 files (345 copied originals plus three new models) remained
  byte/mode identical throughout the test. The archive retains the 22 complete
  actual inputs and the complete 348-entry inventory; it does not pretend that
  merely listing an unaccessed source counts as executing it.

## Provenance and independence

The preparation copied 345 exact files from the frozen seek source-r2 checkout.
The public seek source checkpoint is
1fd77c93a5f3ecce4b19bc696bec2f17e6b1c502.
The original owner, metadata and seek Python models are reused for unchanged
state admission and lifecycle. New block addressing uses Python integer divmod,
not generated HIA. Independent logical payloads and five-word publication
goldens do not call the new mapper or cursor_commit to derive expected bytes.

The existing indirect fixture/test sources were read at that fixed checkpoint
for format/coverage review only. They are preserved under reference-review-
inputs-r1 and were not executed or imported by the new checks. No e2fsprogs,
mount, filesystem repair or Linux compatibility suite ran.

The first authoring snapshot and an unexecuted pre-test assertion adjustment
are preserved. The adjustment replaced an arbitrary unmeasured matrix-size
threshold with exact category/unique-name completeness before the sole model
execution. It was not a failed test or a change to any prior qualified source.

## Limits

These are caller-supplied immutable image buffers and an isolated ordinary
buffer contract. Request word 32 remains opaque; no real user pointer or
physical address is dereferenced. No default syscall integration, real usercopy,
image lifetime, device admission, privilege transition or physical adoption is
claimed. The oversized capacity-refusal fixture tests the original addressing
gate and is explicitly not a Linux ext2_max_size admission claim.

## Recheck

The 22 imported/read files are preserved in model-audit-r1/inputs with their
original modes. The source-only command from that restored tree is:

    python3 -I -S -B model-audit-r1/inputs/tests/test_ext2_regular_read_owner_v1_models.py

The original audit driver and all four original durable jobs, full stdin/argv
records and stdout/stderr are retained separately. Raw original paths and
reports are unchanged. Archive PASS refers to byte/mode and full-member
integrity only; it never supplies new behavioral credit.

## Archive

raw-evidence.tar.xz is a complete relative-path regular-file/directory archive.
archive-index.json records every member, and readback.json records a full
sequential member read and byte-for-byte comparison. No temporary download
URLs or credentials are included. A separate pack-command-records.json will
preserve the packing job itself, avoiding a self-referential archive.
