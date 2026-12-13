# Bounded Linux FIONREAD reference and retained-owner arithmetic

This capsule records a newly executed, bounded x86-64 regular-file `ioctl(FIONREAD)` reference. It supports the subsequent owned-pointer adapter design; it does not qualify that adapter or claim full Linux replacement.

The reviewed publication parent is `f0974c2adb60015aa7fb902fad9ae24cb70af470`. The unchanged reference driver retains its original authoring-parent field, `b25e2e27158e0a6562ff305226f26a9e960b1e18`. The retained native object is taken from the complete, restored, published piov2 runtime.

## Actual executions

| Execution | Controls | Result |
| --- | ---: | --- |
| Host Linux 6.18.64 | 269 | PASS |
| Fixed Linux 7.3.4, PC | 269 | PASS |
| Fixed Linux 7.3.4, Q35 | 269 | PASS |
| Retained native HIA FIONREAD owner | 33 | PASS |

There were two pinned-kernel boots and 538 pinned-kernel calls. The separate host contributes 269 calls. Across the three Linux executions, the collector records and the decoder compares 9,916,416 controlled memory bytes, complete 144-byte file-stat pairs, file contents, shared and independent cursors, descriptor flags, and open-file-description flags.

Each Linux execution contains 137 EFAULT controls. Every controlled byte remained unchanged in all of them, including writable/read-only, missing, and inaccessible split-page combinations. Fault-byte masks are observed from raw output; the reference does not assume a generic prefix-copy result in order to obtain this finding.

The 33 native calls compare the original owner with pinned Linux at EOF, beyond EOF, and near signed/unsigned 32-bit boundaries. They retain the complete object at native index 12, SHA-256 `b745bdb2ea52ca963b94284166c0d5ff7bebbfe59e2fbd0d108c98560c0c906a`. The four-byte signed result of file size minus cursor agrees in all selected cases. Complete request and canonical-state bytes remain unchanged, including the shared OFD and flags. These calls use the legacy output address and do not qualify owned transport.

## Inputs and independence

`tests/linux_reference/owned_fionread_init.c` is a freestanding raw-syscall collector. Its 104-byte input rows contain stimuli only. No expected return, expected state, or oracle table enters the collector or initramfs. A separate read-only shared alias observes all three backing pages without changing the target mappings after ioctl. Actual results and complete observed state are emitted before bounded resources are released.

`tests/linux_owned_fionread_reference.py` authors the controls, freezes source/tool/input identities before execution, constructs the initramfs, and decodes the raw outputs outside Linux. The actual initramfs contains only `dev`, `proc`, `dev/console`, `init`, and `cases.bin`.

The independent reviewer re-encodes the input stream, parses the actual initramfs, rereads recorded sources/tools/commands, replays all three raw streams, and adds a cursor/stat/fault-byte walk. It performs no new Linux execution and does not claim a second independent complete result oracle.

## Fixed Linux source and kernel

The three relevant original source files and Git provenance are in `tests/linux_reference/fionread_locked/`, from [Linux 7.3.4 commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d): `fs/ioctl.c`, `arch/x86/include/asm/uaccess.h`, and `arch/x86/lib/putuser.S`. All three Git blob identities and seven containing Git trees are recomputed. Their original license notices remain intact.

The kernel, configuration and build report were restored byte-for-byte from the already published `validation/pinned-linux-shmem-reference-20261210/kernel-build.tar.xz`, Git blob `b1a500d98396bc0ca04055c5284c32faa68cc2bc`, SHA-256 `6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3`. The bzImage SHA-256 is `52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`. The underlying QEMU binary is pinned to `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`. This capsule does not duplicate that published kernel archive.

## Adapter consequences and limits

The selected FIONREAD contract needs complete four-byte output admission before transfer. A short admitted prefix must produce EFAULT with no output write. The existing signed32 size-minus-cursor arithmetic can be retained within the measured scope.

The reference checks low-32-bit syscall number, descriptor and command handling, full-width pointers, bad-descriptor precedence, mapped-page permissions, shared cursors, and flags. It does not execute HeptaKernel mixed legacy/owned-window routing. That transport and the new adapter require their own native and guest qualification.

For unsupported regular-file ioctl commands, Linux returns ENOTTY while the existing bounded HeptaKernel owner returns EOPNOTSUPP. This known difference is outside the selected FIONREAD command and remains explicit. No arbitrary ioctl, filesystem, device, SMP, or full Linux parity claim is made. **Full Linux acceptance remains HOLD.**

## Complete originals and replay

`originals.tar.xz` is a regular repository file, 367,464 bytes, SHA-256 `0b3d85d50a50133f16d93505efca252509979973e739840bb4099f2fde1d9009`. The index maps all 61 retained originals, totaling 20,260,146 bytes, to their original paths. It includes the fresh Linux and native campaigns, independent reviewer and receipt, kernel-restoration provenance, and explicitly historical metadata.

The previous r1 execution environment lost its `/tmp` files, including its only complete archive. Its surviving summaries are retained under `historical-unavailable-r1/` as a record of that loss. **No lost r1 run or old PASS summary is counted in this qualification.** The current evidence comes from the fresh `qualification-r2` and `retained-owner-r2` executions, now stored in this complete container.

Run the portable check without a compiler, native execution, or virtual machine:

```sh
python3 -B validation/owned-fionread-linux-reference/verify.py
```

The verifier checks every archive member and index identity, replays the actual input/initramfs/raw Linux records and the 33 complete native traces, and verifies the independent review binding. It reports zero new executions. Commands, compiler/linker outputs, raw streams, source snapshots, and report identities remain in the indexed originals.
