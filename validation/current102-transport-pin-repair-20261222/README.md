# Current102 transport source-pin repair

The current102 source build and its independent saved-source verifier passed on ai395. The next transport stage refused the complete original runtime builder because commit b3f7cc21 added the process-cleanup helper to the source closure without updating the dependent transport author fingerprint. The failed r2 revision is retained unchanged outside this checkpoint.

The complete comparison against 4b40312efd58f929966d4296e5b6e0373e50406c found exactly one 40-byte addition: ROOT/'tools/runtime_build_processes.py' in runtime_source_paths(). The three derived transport functions and verify_runtime remain byte-identical. This repair updates only the author commit, byte count and SHA256; the complete-file check stays mandatory.

| Identity | Before | After |
| --- | --- | --- |
| Original builder bytes | 206443 | 206483 |
| Original builder SHA256 | d4ad3ba41ba2305c1ad2a23d76413ba31a9a69d48ceddc38ed6439c06aae953e | 18ea8b8e8d25dc1995c7384ca0905bd8a5bc93b3a0f819f02e80a4409bc483e4 |
| Original source commit | 4b40312efd58f929966d4296e5b6e0373e50406c | b3f7cc21ade77ce84e8ae1aa5de0d2463bf5fd19 |

The generated 8045-byte bindings module remains unchanged at SHA256 7c8e475f47bb4adfef52a0d3f7523da9f348697da3e2c16402e93b4a6a76dcbd. The 29-binding inventory, three complete function inverses, private call map and original globals are preserved.

## Actual validation

On ai395 with Python 3.14.4, python3 -B tests/test_disk_init_getcwd_owned_current_transport.py passed all 16 tests. The suite assembles real ELF64/ELF32 call-map fixtures and rejects opcode, target and return-boundary changes; it also tests whole-source pins and proof admission. It executes no guest or HIA subject. git diff --check passed for the author change.

pin-repair.json is the unchanged repair run report. The copied stdout/stderr are the complete test streams. original-builder-source.diff records the complete historical source comparison, and author-pin-update.diff records the three-line repair. old-pin-search.json and old-pin-search.txt retain the exact additional repository search.

This checkpoint establishes the author repair and its source/ELF regressions. It does not claim a successful complete current102 transport/cache build, a guest run, a default-runtime switch or full Linux acceptance. The separate fresh cache run and transport proof continue in independent output directories. Compiler locks and the default runtime graph were not changed by this repair.
