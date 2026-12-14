# Runtime96: observed NONBLOCK fixture/model failure

**The complete runtime workflow failed.** [Run 49278690906](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49278690906), [job 151615520461](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49278690906/job/151615520461), executed source `81d776f5e438f331ee8d8b8044b1625d9f1ff72e` from 12:25:25 to 13:55:09 UTC on 2026-12-14. This was an assertion failure, not a timeout.

## Exact failure and diagnosis

The first traceback at 13:43:32 UTC ends with `AssertionError: ('append-write', -28, 13)` in `disk_init_nonblock_runtime_support.expected`. The QMP frame dumper called this independent host oracle before completing guest observations. The printed -28 is the model result, not an independently extracted guest return. It does not establish a production owner defect or qualify the planned 146 syscall returns.

The [real fixture generator](https://github.com/TrillionniumFoundation/HeptaKernel/blob/81d776f5e438f331ee8d8b8044b1625d9f1ff72e/tests/ext2_vfs_fixture_support.py#L15-L42) authors alpha with 4096 bytes, filling the canonical inode capacity. Workload A writes 11 bytes at cursor 7, sets APPEND, then demands a 13-byte append; preceding calls do not resize alpha. The [independent admission model](https://github.com/TrillionniumFoundation/HeptaKernel/blob/81d776f5e438f331ee8d8b8044b1625d9f1ff72e/tests/test_x86_vfs_write_preflight.py#L37-L68) takes append position from inode size, computes no available room, and returns -28.

The [preparation-only path](https://github.com/TrillionniumFoundation/HeptaKernel/blob/81d776f5e438f331ee8d8b8044b1625d9f1ff72e/tests/test_disk_init_nonblock_runtime.py#L188-L195) instead uses a 2399-byte alpha. Its PASS covers a different capacity boundary. `source-diagnosis.json` retains the complete call chain and pinned excerpts; `source-bindings.json` binds 15 reviewed files by Git blob and full UTF-8 SHA-256. Actual artifact payloads were not downloaded here.

The target exited 1. Make waited for the already running static binding, then exited 2 at 13:52:41. Positional-provider qualification and the final coordinated receipt were skipped; artifact upload succeeded. This commit changes no source, test, workflow, expected result or capacity. Any correction requires its own completed run.

## Partial evidence

| Printed result | Reported scope | Qualification limit |
| --- | --- | --- |
| Preparation PASS | 4 planned boots / 146 planned returns; 0 native-owner calls and guests | Different alpha length |
| Runtime cache PASS | Image SHA-256 `7c5ee244e3daeec2f5b8ba28f8be30f2c3f5e0754240aad0b9515cd69ea18178`; 0 QEMU boots | runtime_qualified=false |
| NONBLOCK host PASS | 36,486 owner entries; 16,396 original-router calls; 604 Linux fixtures; 27 compiled controls | 0 privileged bridge calls and guests |
| NONBLOCK binding PASS | 96 objects; 40 controls; required syscall stack 172,048 bytes | 0 native executions/QEMU boots; runtime_qualified=false |

The aggregate declared 93 distinct targets: serial cache plus 92 targets under make -j2. Declaration is not completion. `partial-observations.json` preserves the full declared list and selected emitted results; `json-observations.json` preserves all 90 original JSON lines, including earlier standalone campaigns. Their counts are not combined into a completed runtime qualification. Buffered `--output-sync=target` timestamps do not necessarily mark process start.

## Retained identities

The exact decoded log is 248,273 UTF-8 bytes, SHA-256 `bc1860b06eb5df90b69fcadb328b61d26312917d2c2f468677113c566cf1ffcc`, preserving its original BOM and line endings. Original JSON strings are authoritative; the parsed convenience view retains large integers losslessly.

| Artifact | ZIP bytes | SHA-256 |
| --- | ---: | --- |
| [16759807895: runtime](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49278690906/artifacts/16759807895) | 736,276,607 | `9ef6a01999bbf8d8b8e070cc909f32e0168a4c41e843be6de61c1dd0e5a049b0` |
| [16750947308: QEMU](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49278690906/artifacts/16750947308) | 24,528,271 | `81f0bea2dd74d292f220ff17dacd157ba0797eb104dd57638f871f62e45c3323` |

Artifact identities agree between API and uploader stdout. Neither ZIP was downloaded or independently rehashed here. Recorded expiry is 2026-12-21; API retention is not permanent archival storage. The collector executed no repository/native program, guest or archive member. The manifest covers every retained file except itself.

**Runtime96 remains unqualified; full Linux acceptance remains HOLD.** Host-component PASS remains scoped to that campaign. No result is attributed to another source commit or a later candidate.
