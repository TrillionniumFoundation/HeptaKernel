# Ordinary memory and frame native evidence

This batch seals the existing `test-native-disk-init-memory-admit`,
`test-native-disk-init-memory-start`, and `test-native-vfs-frame-bridge`
campaigns. It adds evidence acquisition, exact archive reconstruction, saved
replay and runtime102 object binding. The original HIA implementations, tests,
Make recipes, native gates and coverage files are unchanged. The driver runs
the targets' unchanged ordinary-native command sequences against a qualified
fresh101 baseline; it does not run Make dependency resolution or boot a
production image.

These are ordinary host calls over caller-owned buffers. The result remains
`full_linux_acceptance: HOLD`, `runtime_qualified: false`, with zero guest
executions, zero CPL3 entries and zero privileged executions. No new default
runtime adoption is claimed by this batch.

## Original executions

All three original command sequences completed with exit status 0. The durable
process receipts retain the launch arguments, terminal state and complete
stdout/stderr. The driver also retains every original subprocess command,
output, return code and source identity.

| Campaign | Real coordinator/frame calls | Controlled coordinator calls | Additional direct original-provider calls | Recorded target HIA entries |
| --- | ---: | ---: | ---: | ---: |
| memory-admit | 61 | 130 | 51 | 242 |
| memory-start | 225 | 400 | 0 | 625 |
| frame bridge | 7,004 | 0 | 0 | 7,004 |
| Total | 7,290 | 530 | 51 | 7,871 |

There are 7,820 coordinator/frame trace records. The 51 direct provider
observations are retained within the corresponding memory-admit records.
Controlled imports are compiled C instrumentation; they receive no credit as
real HIA providers. These counts describe the explicitly observed target
entries, not compiler or admission-gate internal execution counts.

Memory-admit retains 12 successful real cases, 39 real provider refusals and
10 outer shape refusals. Its 2 replay refusals are included in those totals.
The 130 controlled coordinator cases include 120 measured provider entries
and 10 refusals before provider entry. The campaign checks request copying,
counter wrapping, unchanged gaps, exact subviews and complete u64 status
forwarding. It compares the real coordinator with the unchanged original
provider and independently checks the original interval model's status,
receipt and canonical intervals.

Memory-start retains 159 successful real cases, 32 PMM refusals, 23 claim
refusals and 11 shape refusals. Its 3 replay refusals are included in those
totals. The real-provider entry counts, PMM 214 and claim 182, are model
expectations; real internal entries were not independently instrumented.
The controlled import counters measured PMM 400 and claim 40. Stage two's
expected result consumes the stage-one model, never observed native output.

The frame campaign invokes the actual fresh101 ordinary library's
`native_vfs_frame_bridge`. It covers normal VFS calls, high-word syscall
numbers, identities, process/exit handling, malformed captures, shape
refusals, fstat, pathname stat/lstat, newfstatat and getcwd. The 7,004 count is
read from the complete results/trace sequence; it is not inferred by dividing
the root-byte total or summing overlapping category counters.

## Byte comparison scope

| Campaign | Original observed/compared root bytes | Saved canary bytes with replay comparison credit |
| --- | ---: | ---: |
| memory-admit | 803,546,192 coordinator root bytes; 835,584 direct-provider work bytes | 46,464 |
| memory-start | 48,650,880 observed; 48,592,360 exactly compared | 0 |
| frame bridge | 125,811,936 exactly compared | 0 |

Memory-start's original model permits exactly 58,520 private PMM scratch
bytes to vary across the retained cases. Those bytes remain in the saved
observations and receive no exact-comparison credit. Its 20,520,000 gap-byte
comparisons remain exact. The saved reader enforces the same exclusions.

Memory-admit retains complete guarded allocations as 187 content-addressed
gzip blobs: 56,482,352 unique uncompressed bytes and 230,014 compressed bytes.
Its original saved reader rechecks every blob, full allocation guard,
coordinator result and direct-provider observation.

The original memory-start and frame traces retain complete payloads but do
not retain post-call canary bytes. Their canary preservation and loaded-text
preservation are original runtime assertions recorded by the original tests.
The saved reader does not invent missing canary or live-memory observations.
This distinction also applies to memory-start's original 120,000 reported
guard-byte comparisons.

## Binding to the 102-object candidate

The binder rereads all 102 complete candidate objects, both candidate images,
the fresh101 predecessor report and the selected source snapshots. The
candidate report is
`e3cb5b5bb0db0e8f322028703693e606dee5dbd9a348af500a671290f652f7ba`;
the predecessor report is
`998560d4370cbd3c1934ba864cab17ef59734361eff7eba5eefca8ffe0845069`.

| Subject | Exact complete caller object SHA256 | Candidate inventory index |
| --- | --- | ---: |
| memory-admit | `312b300d55a023bbf78fd746d153c255254d5da5f4217113ab4256366f501430` | 80 |
| memory-start | `a7ddd3eab2a87cd1b793c4bfc75a847e9205af0a928abc3197d80378dd914be8` | 79 |
| frame bridge | `aea4f2eee60a0702d8cbaa8edee00e0e6be9cb277c62718ecda91f79fda1267d` | 26 |

The memory-admit providers match indexes 45–48. The memory-start providers
match indexes 53–56. All eight are the complete original objects, including
their metadata, and their adapted source bytes are retained.

This is a source/object identity binding. The frame observations came from
the fresh101 ordinary library retained by the candidate, while the two
memory component libraries independently compiled and admitted five-object
graphs preserving the original four providers. This batch does not boot the
102-object image or rerun the full production verifier. Original native
build reports retain the two identical compiler outputs, locked profile
qualification receipts and unchanged native admission results.

## Complete archive and exact gzip restoration

The final archive contains **1855 files**, **590 frozen
repository source files** and **579442409 uncompressed file bytes**.
Its byte identity is:

- Bytes: `39669980`
- SHA256: `9e899dc509f3e7f4682a3d17878f0e9876c50de99a683a5a9320613bedcfa510`

The large frame trace is factored without deleting any observation or field:

| Retained stream | Bytes | SHA256 |
| --- | ---: | --- |
| Original gzip | 107,163,005 | `153b369ead34bd4f4a623e60e37f208d15df1aec99705263903eb18cb7d43494` |
| Complete uncompressed JSONL payload | 504,312,426 | `ceff04d55a0210ef5022a6109da1b81a173618316d5d5dfc4d7deb0915bb18af` |

The archive retains that entire JSONL stream, the original gzip header and
trailer, and the exact raw-deflate recipe. Both packaging and saved replay
reconstruct the original gzip and require its complete byte hash to match.
The observed encoder was zlib 1.3.1, level 9, with sync-flush followed by
finish. A different encoder that cannot reproduce the original stream causes
a closed failure; the original full observation payload remains retained.

The archive includes all files from the three new run directories and their
acquisition directory, plus source bindings, original component objects and
libraries, the two runtime reports, all 102 candidate objects, candidate
images and relevant original provider receipts. It does not duplicate the
complete compiler installations or every intermediate fresh101 build
directory. Their original identities and qualification receipts remain in
the original reports.

`evidence/archive-index.json` orders five archive parts of at most 8 MiB and
records each part's offset, length and SHA256, plus the whole archive
identity. No part is optional.

## Saved replay

The saved reader validates the archive manifest, path bindings, complete
source closure, original process receipts, object and text hashes, saved
double-compile outputs, original admission receipts and runtime102 identity
binding. It restores the exact original gzip before replay.

It evaluates the original authored case loops from the frozen test modules
with saved-observation callbacks. The original tests are not edited. The
memory-admit path also invokes the unchanged original saved reader. The
memory-start path enforces the original stage models and private-scratch
exclusions. The frame path regenerates the original complete expected
sequence and compares every saved root and result.

This is replay through the same original oracles, not a newly independent
semantic oracle. No named native library may be loaded during replay; child
process creation is blocked. Replay performs zero new native target calls,
zero HIA/native compilations and zero guest executions.

The final saved replay is `PASS`: 7,820 coordinator/frame records plus
51 direct-provider observations. Thirteen negative controls are rejected:
wrong frame label/status/length, missing frame root, changed output byte,
wrong full-width memory-start result, invented private-scratch exclusion,
changed protected gap byte, changed saved admission canary, changed frozen-oracle identity, inflated count,
invented guest execution and invented default adoption.

Four reader development failures are retained under `runs/acquisition/`,
including each failure receipt and reader source. They concerned absolute
versus relative driver spelling, JSON key order versus explicit provider
order, and frozen-source paths in nested oracle metadata. JSON normalization
alone did not resolve the last difference. The reader now accepts only the
exact original driver spelling and working directory, uses the original
module's explicit `PROVIDERS` order, and verifies each temporary oracle
file's complete bytes/SHA256 against the original `source_inputs` identity
before restoring only its original path field. It then compares the entire
aggregate. The third and fourth attempts reached every authored per-row
check before the metadata comparison failed. Original native outputs were
not changed or rerun.

From this directory, reconstruct and replay with an output directory on a
filesystem with sufficient space for the complete uncompressed evidence:

```sh
python3 -I -S -B archive_parts.py join \
  --index evidence/archive-index.json \
  --sha256 9e899dc509f3e7f4682a3d17878f0e9876c50de99a683a5a9320613bedcfa510 \
  --output /absolute/new-run/raw-evidence.tar.xz

python3 -I -S -B verify_saved.py \
  --archive /absolute/new-run/raw-evidence.tar.xz \
  --sha256 9e899dc509f3e7f4682a3d17878f0e9876c50de99a683a5a9320613bedcfa510 \
  --output /absolute/new-run/saved-replay.json \
  --controls
```

The commands create new paths and refuse to overwrite existing outputs.
`gzip_stream_factor.py` must remain beside `verify_saved.py`.
`run_original.py` documents and runs the three unchanged ordinary native
entry points when a qualified fresh101 baseline and locked compiler
profiles are available. `bind_candidate.py` independently produces the
read-only runtime102 binding.

This batch does not qualify physical memory operation, owned-user transport,
CPL3 syscall execution, scheduling, signals, SMP, default execve, default
uname, additional architectures or devices. It does not change coverage
counts or mark the full Linux rewrite complete.
