# Qualified runtime93 descriptor activation

All 12 campaigns in the unchanged descriptor-activation workflow passed at source `d587079d7b23d7cb5756756c872e8c837f77171c`, tree `09c88ae11e63be95d723b5577f3a2d67293809e2`. The durable original task exited zero after the final workflow aggregation. The image contains 93 native objects and 25 assembly CALL sites.

| Campaign | Observed result |
| --- | --- |
| Coordinator host | 966 native calls, including 34 compiled controls |
| Production transport | 368 entries, 560 controlled terminal calls, 16 memory captures, 352 refusals |
| Activation binding | 81 rejected alterations |
| Preserved stop binding | 68 rejected alterations |
| Boot / fault / exit / callback stacks | 48 / 40 / 57 / 19 rejection controls |
| Stop paths | 4 actual guests and 4 delivered exceptions |
| Normal runtime | 12 boots, 308 syscalls, 308 returns |
| Process runtime | 6 boots, 150 syscalls, 144 returns |
| Readonly runtime | 12 boots, 308 syscalls, 308 returns |

The guest campaigns total 34 boots, 766 syscalls and 760 completed syscall returns. The process campaign exercises six terminal exits. Every stack retains the original factor of three plus 4,096-byte reserve: boot requires 65,056/65,536 bytes, fault 16,048/16,384, and exit/callback 172,048/262,144.

## Evidence and environment

`qualification-report.json.xz` is a lossless compressed copy of the original 28,052,556-byte workflow report, whose SHA-256 is `17d23676b5d5cb5065ecabdbc78416fff631f2b29ee350235e9e0086076b7fa4`. Its compressed size is 331,808 bytes and SHA-256 is `4599a4a1d85bd97c50d0402a2ac4a7f7067977a5fdcfd5ba80d812491ba694cd`. Both identities and the decompression round trip were independently checked after transfer.

The original full reports retain their original paths. Raw native objects, images, guest memory and disk evidence remain at the recorded remote locations. The compact observation, execution receipt and copy receipt identify the exact sources, 12 qualified compiler profiles, qualified QEMU, compatible binutils and resource limits. This publication adds no executions.

The initial binutils2.46 attempt failed on a disassembly spelling rejected by the unchanged stack checker. A task-local, verified Debian binutils2.44 toolset restored the expected syntax; compiler locks, proof checks and stack margins were unchanged. The failed first attempt remains failed.

This qualifies the named bounded runtime93 campaign. It does not complete the full current-image runtime matrix, general process semantics or the complete Linux rewrite. Full Linux acceptance remains **HOLD**. Historical runtime91 normal/process failures retain their original status.
