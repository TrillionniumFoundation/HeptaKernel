# Ext2 regular-file resident read owner: original source cohort

This capsule preserves the frozen source and source-only qualification for ext2_regular_read_owner_v1. The eight new source files were published at 5e18e34401a9d7c10fb0eb205372b3b6a7161f8a; the source checkpoint Git blob is 4d4e00a4ba8ee02b284ed3311bfee1670b090fb6.

The original audit ran **7 source/model tests**, including **689 golden cases interpreting the actual new entry IR**, **23 new-entry flow steps**, **25 unchanged-model setup/flow steps**, and **5 source mutation controls**. The interpreter represents 33 unchanged private HIA function bodies with Python seams. These results do not establish machine-code, caller, guest, or default-kernel integration behavior. The source helper retained 29 complete owner helper functions and four complete inverse-renamed mapper helpers.

## Preserved original execution

| Stage | Original durable job | Exit |
|---|---|---:|
| Prepare source | 1a2a0ba8c6f-d253-e7e8 | 0 |
| Install independent models | 1a2a0c87552-d253-e9c4 | 0 |
| Source and entry-IR audit | 1a2a0c8ac12-d253-e9cc | 0 |
| Stage original source publication | 1a2a0c97c3c-d253-e9e8 | 0 |

All four original stdout/stderr streams and durable job files are retained. The source audit has 32 actual source inputs with exact snapshots. Its complete preflight inventory has 353 files: 345 inherited files plus eight new files. The package rereads all 353 current source bytes and modes, the 32 original snapshots, all eight source-publication rows, and the original 345-file parent inventory without executing their Python/HIA content.

## Contents and replay boundaries

The raw-evidence.tar.xz archive contains source/, the four original-stages/ directories, the four original-jobs/ directories, and the complete package driver, requests, observations and verification records. The manifest.json binds every regular tar member by size, SHA-256, Git blob identity, POSIX mode and original path. The readback.json records exact full-member readback and a second check that original source/stage/job bytes and modes remain unchanged.

No source test, HIA compilation, native gate, subject load/call, privileged operation or guest was run while packaging. The original source audit also records zero HIA compiler/native/gate/guest execution. Ordinary system Python and its standard library are host dependencies; this source capsule does not claim to package an entire Python installation or toolchain.

The source audit's original nonempty stderr is the retained unittest progress stream, ending in OK. Initial packaging metadata processing encountered a non-JSON directory-listing response; subsequent metadata reads retained complete original streams. A later local JavaScript template parse failed before dispatch. Both packaging preparation errors are retained separately from the original successful source jobs; neither launched a new remote job nor reran a source test.

The root agent remains the sole branch/ref publisher. Archive creation and immutable blob transport do not update repository refs.
