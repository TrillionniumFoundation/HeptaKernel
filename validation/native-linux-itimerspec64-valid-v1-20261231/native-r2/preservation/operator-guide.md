# itimerspec64_valid native byte preservation

## Status

The two tools are SOURCE ONLY and independently CLEAR_SOURCE_UNEXECUTED. Root owns the final actual seal, first pack and first fresh restore. This preparation has executed no pack, restore, test, candidate, compiler, target, decoder, guest or host command, and changed no Git ref.

Packer: e0b4a2cc81d0985f365cef3889fb3ea466ab91ef, 35519 B, SHA256 eeaf1fb26056c9ce5762ceb732bb632a1262c3f4fe41019ca3b8212af83e0b1e.
Reader: e640371f43de8610ed7cdba9a9296d19b696bba5, 42039 B, SHA256 f81d51d2e8d2430d677b05671087795d1369b201d3f98c2e9d4371a4af56564f.
Independent review: 1fa6b21405376cd35a70b0aa0ac6d5920016dfdc.

Both reuse the qualified timeconv tools with exactly 20 recorded source substitutions and full inverse proofs. The corrected identity-row callback is retained. Archive, split, restore, mode, no-follow, explicit-allowlist and execution-denial algorithms are unchanged. Their metadata_plan bodies are identical.

## Actual input contract

Campaign root: /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2

The actual input manifest b9c9731dd1e0d1fec25a27bc1b7a5b63df54cfe2 and preflight f9b32fce867af8b1239748da8f04f6f985f5493c bind 182 source files / 2,266,780 B, 43 qualified files / 10,241,934 B, 7 external tools, and the actual 101-file native closure / 1,280,781 B.

The exact six-key seal schema is heptakernel.itimerspec64-valid-native-preservation-inputs.v1. Keys are schema, campaign_root, input_manifest, preflight_report, terminal_reports and extra_files. The separate seal-contract document f5951297fa68fb8bba6a5588abb0acf3ac2f7f63 describes every row and role. That contract document is not a seal.

Terminal roles and paths:
- hia_build: hia-build-r1/report.json
- native_run: native-run-r1/report.json
- original_c: native-run-r1/linux-reference/report.json
- ordinary: native-run-r1/ordinary/report.json
- protected: native-run-r1/protected/observed/report.json
- protected_process: native-run-r1/protected/process.json
- saved_replay: native-replay-r1/report.json

All seven real terminal files were supplied by root and fetched completely from their immutable Git blobs. No report body is reconstructed or rewritten. Native counts are read from those original reports, never filled from a model or planned constants.

## Explicit extra files

Each extra row has exactly kind, archive_path, path, bytes, sha256, git_blob and mode. Use unique archive paths beginning preparation/ or captures/, with source files outside every frozen source/tool/build/run/replay tree. Required kinds are operator-receipts and source-history.

Include all actual source preparation/manifests/reviews, original requests, process receipts, complete stdout/stderr, source-gate and contract reports, materialization/recovery records and the seal-author source. Preserve the original first 22-contract evidence; do not recreate it by rerunning tests.

The original histories include:
- source-gate bundle e3ea35092204c3fd774efc66f055dbd321fc9dfc
- C builder/contracts bb0e68ca08f53a0dbba2272ee739263f7ce48af1
- final native source 6a83642d905c6effa66c9e5547542210ce82434a
- preflight 2fd8e6f58374612a1974f6054f0e8f21571efaa4
- this preservation's exact source/delta/contract/guide/review/history

Do not fabricate a prior failure. If a real prior-failure-archive or prior-failure-report is retained, both kinds are required. Preserve any real failed/interrupted request and its original captures.

Automatically retained data comprises the seal, input manifest, preflight, both tool sources, all source/tool files, all seven final reports, complete declared build/run artifacts, exact nested original-C/ordinary/protected inventories, required source snapshots and the saved-replay audit journal. No campaign-root walk, unrelated-job search or sidecar read occurs.

## First pack command template

Only after root freezes and hashes the actual complete seal:

```sh
LC_ALL=C LANG=C /usr/bin/python3.13 -I -S -B \
  /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preservation-tools/pack.py \
  --seal /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preservation-tools/final-seal.json \
  --seal-sha256 ACTUAL_SEAL_SHA256 \
  --reader-source /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preservation-tools/reader.py \
  --reader-sha256 f81d51d2e8d2430d677b05671087795d1369b201d3f98c2e9d4371a4af56564f \
  --output /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2-delivery-r1
```

The output must be an absent campaign sibling. BYTE_CAPSULE_WRITTEN is success. The output contains capsule.json, members.json, original seal.json, report.json and ordered complete-evidence.tar.gz.partNNNN files. Full parts are 8,388,480 B; actual final size and part count are derived from the produced stream.

## First fresh restore command template

Use the actual completed capsule.json digest:

```sh
LC_ALL=C LANG=C /usr/bin/python3.13 -I -S -B \
  /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preservation-tools/reader.py \
  --capsule /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2-delivery-r1/capsule.json \
  --capsule-sha256 ACTUAL_CAPSULE_SHA256 \
  --output /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2-restored-r1
```

The restore root must be absent, a campaign sibling and disjoint from delivery. The reader verifies each part and complete compressed stream, exact ordered regular-file tar membership, complete decompressed stream, every restored byte and original mode. It reconstructs the complete allowlist from restored files only; it never reopens original campaign paths. BYTE_RESTORE_PASS is byte-preservation success, not a new native qualification.

Keep exact requests and complete process/stdout/stderr for pack/restore, including real failures. Early metadata refusal may leave no output/report; preserve actual absence. Never overwrite output or repeat an unknown effect. No directory-mode or runtime-internal-state completeness is claimed; .hepta-* paths, symlinks and special files are refused.
