# Re-executed Linux CLOEXEC reference, 2026-12-21

The runtime101 matrix could not start two descriptor-ioctl targets after their external reference report became unavailable. This package retains a fresh execution of the unchanged reference collector against the repository's locked Linux image, followed by the original complete source/tool/artifact readback.

## Completed observations

The host executed 246 reference calls. Two actual Linux guest boots, PC and Q35, executed another 492 calls. All 738 complete observations passed. These are Linux reference executions; they add no HeptaKernel boot or native HIA call.

The pinned kernel was restored from the already-published 4,493,052-byte archive at `validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz`, SHA256 `6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3`. All 15 retained build artifacts, the build receipt, configuration and kernel image passed the unchanged validator. The image SHA256 is `52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`. No Linux kernel was recompiled.

The successful collector used the exact frozen `frame-main43056/source` files. Its report identifies all 16 source inputs and the current execution tools. The first launcher attempt used Python isolation flags that removed the sibling module import path; it stopped at import before any collector or guest execution. Its complete failure receipt and streams are preserved. The second attempt used the original script's normal `python3 -B` invocation and passed without changing source code or assertions.

## Complete evidence and portable replay

`observations.tar.xz` contains every successful collector output, complete raw host/PC/Q35 records, source snapshots, command records, both launch drivers, authoritative process states, and the earlier import failure. `manifest.json` binds each regular member's original path, size, mode and digest. Each member was reread against the originals after compression.

Run `python3 -B replay.py --directory <this-directory>` to verify every archived byte and decode all three saved observation streams through the exact retained decoders. `replay-result.json` is the successful independent archive replay from this campaign. Replay executes no native collector, HIA code, or guest. It verifies the saved observations and their source decoder identities; it does not repeat the historical live toolchain check or a Linux build.

The separate original ioctl runtime/caller targets retain their own qualification reports. This reference capsule alone does not establish that those targets or the complete 82-target matrix passed. Whole-Linux acceptance remains **HOLD**.
