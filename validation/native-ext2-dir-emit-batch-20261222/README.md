# Single HIA directory coordinator: original native evidence

`summary.json` and the unchanged original reports record the actual native campaign and saved replay. The coordinator source is 13,463 bytes, SHA256 `07954e852ac56d9d86a7c5fadd9908d2a01f3b5a716a5629bb8942de74222e0c`.

| Attempt | New compiler invocations | Coordinator entries | Mutant entries | Native gate entries | Guest boots |
| --- | ---: | ---: | ---: | ---: | ---: |
| r1 harness refusal, retained | 9 | 0 | 0 | 1 | 0 |
| r2 native PASS | 15 | 220 | 3 | 4 | 0 |
| r2 saved replay PASS | 0 | 220 | 3 | 4 | 0 |

The failed first harness misinterpreted the existing gate's topological ordering. Its actual numeric gate return was not saved before the assertion, remains unknown, and is not reconstructed. Its complete original output/workspace, source, commands and failure records are preserved.

The successful runs cover 76 boundary cases, 81 calls walking the 1 MiB synthetic directory's 1,026 records, and 63 calls walking six original ext2 exports with 249 records. Three compiled cursor mutations are detected. Every context byte, output byte, image byte and accessible guard region is checked. The native and saved journals are identical after decompression. Source-derived inputs and expectations are regenerated on saved replay; no arbitrary-report-author authentication theorem is claimed.

`raw-evidence.tar.xz` is the complete compressed original packet, including both attempts, 71 source inputs per attempt, 43 private qualified tool inputs per attempt, original filesystem image archive, all compile/link/nm commands and streams, four-object bundles and gate output/workspace, complete compressed call buffers, reports and process records. It has 1,802 regular members and 34,415,132 bytes of payload. The packet is 2,828,296 bytes, SHA256 `fb0986596e865936b7b76879c1275947c7804d251490a4cf3efe1ae1ddd64159`.

`manifest.json` gives each member's original byte count, SHA256 and mode, plus the two canonical AI395 roots. `readback.json` records complete verification on that execution host. `primary-readback.json` independently checks every member after version-bound chunk transfer. Workspace space was limited, so primary verification streamed the full archive and wrote four exact original reports separately; it did not claim a complete uncompressed filesystem restoration.

The key archive members are:

* `payload/attempt-r1/campaign-r1/native/report.json`
* `payload/attempt-r2/campaign-r1/native/report.json`
* `payload/attempt-r2/campaign-r1/saved/report.json`
* `payload/attempt-r2/campaign-r1/native/build/build-report.json`
* `payload/attempt-r2/campaign-r1/native/native-cases.jsonl.xz`
* `payload/attempt-r2/campaign-r1/saved/native-cases.jsonl.xz`

Original absolute paths and report bytes are preserved. Restore each attempt beneath its manifest-declared canonical root, with the recorded host Python/binutils identities, to run its saved verifier unchanged. A new location requires a new campaign and new receipts. The immutable tools were reused through their original validators; no new bootstrap, Linux mount, Linux syscall reference run, e2fsprogs command, default kernel integration or guest boot is credited by this packet.

The candidate interfaces and reproduction commands are in `docs/native-ext2-dir-emit-batch-native.md`. Historical source-only checkpoints and preceding mapper/snapshot campaigns retain their original scope and counts.

The independent primary [root-review.json](root-review.json) verifies every archive member and all 71 current source inputs, regenerates all 76 selected cases and seven complete walks, and recomputes each of the 223 distinct whole-buffer records. Both original journals are byte-identical. It also recomputes all four linked bundles and all 1,275 directory records. The retained [root-review-driver.py](root-review-driver.py) is the exact historical workspace driver; this review starts no compiler, HIA entry or guest.
