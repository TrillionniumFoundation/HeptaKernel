# Independent full frame validation at main 43056e9

This capsule records a fresh build and execution from commit `43056e9b4c929898b0025d1d393978d6bfbd27d0`. It closes the earlier frame-observer failure caused by a stale newfstatat oracle identity. The original failure remains a separate failed run.

## Observed result

The unchanged `tests/test_vfs_frame_bridge.py` and original native verifiers passed **7,004 native frame calls**, including **5,310 newfstatat** and **415 getcwd** calls. The campaign compared **125,811,936 bytes** across complete request, user and canonical state roots. It did not execute guest boots or claim complete Linux compatibility.

The fresh runtime contains **101 ordered native objects** and **553 native build inputs**. At comparison time, every complete ordered object and the complete 2,514,896-byte ELF matched the original runtime101 baseline byte for byte. All 553 build-input sizes and SHA256 identities matched. The ELF SHA256 is `36f0c7f7ac0546b8c213d8d3b20f6f93cdc05c36a3c3e69c71e58ef07000b181`.

The retained comparison records the actual historical comparison time; it does not assert that the original baseline output directory still exists. Subsequent externally interrupted jobs and artifact cleanup are separate events.

## Source and verifier scope

All 3,495 materialized source files were reread against their exact Git-source map. The frame observer's shared source-input comparison identifies only `tests/disk_init_newfstatat_support.py` as changed between its historical failing input set and this successful input set. The native build inputs did not change. No old object, ABI, source hash, provider check or saved-report verifier was relaxed.

`qualification-driver.py` is the actual execution driver. `qualification-summary.json`, `native-comparison.json.gz`, `observer-comparison.json`, the full compressed runtime/frame reports, and `source-map.json.gz` retain identities and commands. The original native artifacts must accompany any independent full saved-report re-verification; the report and image alone are not a replacement for those artifacts.

## Complete trace

The exact original trace is a 107,163,005-byte gzip, SHA256 `ad32cb4d4362c81daf28ea8ef7ae01fe81f28a316ad6799d6e145737bd97b510`. Its 7,004 JSON lines contain complete before/after roots, totaling 504,312,426 uncompressed bytes. It is stored losslessly as ordered XZ byte parts listed in `trace-parts.json`; the combined XZ is 35,800,356 bytes with SHA256 `5c577cbd6230327bf87e651422946f77bec26ec46b5baa670429de68f7445b11`.

Run:

```sh
python3 -I -S -B restore_trace.py --output /absolute/new/path/calls.jsonl.gz
```

The restorer verifies every part, the assembled XZ, the full raw JSONL identity and line count, and the recreated gzip identity. The exact gzip reconstruction was verified with Python 3.14.4 and zlib 1.3.1 using the preserved filename, timestamp, compression level and line-write pattern. Other compressor versions may produce different gzip bytes; the restorer rejects such a difference.

No qualification credit is transferred from these host calls to guest execution, scheduling, SMP, arbitrary filesystems or full Linux acceptance. Full Linux acceptance remains **HOLD**.
