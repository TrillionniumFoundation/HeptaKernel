# Pinned Linux reference observations for the runtime100 matrix

This package preserves the actual Linux reference observations used by the runtime100 compatibility matrix. The reference job `1a296e3ad62-d253-247a` completed successfully with two pinned Linux 7.3.4 boots, on PC and Q35, and 492 observed calls. These are Linux reference executions; they add no HeptaKernel guest, native HIA build, or native HIA syscall credit.

## Complete observations

`complete-observations.tar.xz` contains 45 regular members, including the complete reference reports, raw observations, command and process records, source copies, run drivers, and the first preparation failure and restoration record. Every member was reread against `member-manifest.json` after compression. The archive is 118,408 bytes, SHA256 `37fa7f42b86e1b38c330f40bd75c97020b2e0499f1929eae2b2cc2c850f62ef9`, Git blob `b9fa7f8f3ca13d4fd9f86fea18653067d459888e`.

The complete observations report is 1,363,902 bytes, SHA256 `1c1b8c4558591359e193517f6ddebb36d20298cf3b8b6face9a92d3a07c976b9`. The manifest and `archive-receipt.json` bind the package and each retained member. Packaging introduced no additional test executions.

## Reference provenance

The isolated runtime100 checkout initially lacked the already-published reference kernel archive. Preparation stopped at that missing file. The exact tracked archive was restored from the qualified predecessor checkout, with all bytes and the Git blob identity checked, before the successful second attempt. Both attempts are retained.

The restored reference input is [kernel-build.tar.xz](../../pinned-linux-shmem-reference-20261210/kernel-build.tar.xz), 4,493,052 bytes, SHA256 `6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3`, Git blob `b1a500d98396bc0ca04055c5284c32faa68cc2bc`. That existing archive and external toolchain binaries are referenced by identity rather than duplicated here. This run restores and verifies the published pinned kernel; it is not a fresh Linux kernel compilation.

## Qualification boundary

This evidence supplies the Linux side of selected compatibility comparisons. The runtime100 native image qualification and each matrix target have their own reports. A successful reference run alone does not establish a completed 82-target matrix, a full GitHub Actions workflow, or full Linux equivalence. Full Linux acceptance remains `HOLD`.
