# Ext2 directory composition on PC and Q35

This fixture runs five compiled HIA objects in a bounded x86 guest. The existing privileged virtio snapshot owner reads a complete immutable disk image. A single ordinary HIA coordinator then calls the separately compiled directory linearizer, ext2 record snapshotter and Linux `dirent64` emitter. The assembly fixture provides boot, requests and byte observations. The directory and device algorithms execute in the HIA objects.

The first completed campaign made eight actual boots: four image cases on PC and Q35. It completed 84 coordinator calls, eight device snapshot calls and 106,500 512-byte sector reads. A separate saved verifier re-observed all eight traces and 84 original calls, with one actual native link-gate call and zero new guest, owner or compiler execution. The exact reports and original failed first cohort are in `validation/native-ext2-dir-emit-guest-20261222`.

## Reproducing the campaign

Supply the original qualified Core, Kernel, Views and Disjoint compiler directories and the captured Debian QEMU 10.0.13 runtime. Each original loader and profile lock is checked. The emulator wrapper, binary, complete 169-file runtime manifest, every member's bytes and mode, and exact file inventory are checked before execution. There is no compiler or emulator substitution mode.

```sh
python3 -I -S -B tests/test_x86_ext2_dir_emit.py \
  --core-compiler /qualified/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /qualified/views \
  --kernel-compiler-dir /qualified/kernel \
  --disjoint-compiler-dir /qualified/disjoint \
  --qemu /qualified/qemu/runtime/run-qemu \
  --qemu-binary /qualified/qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /fresh/ext2-guest

python3 -I -S -B tests/test_x86_ext2_dir_emit.py \
  --verify-only /fresh/ext2-guest/report.json \
  --output /fresh/ext2-guest-saved
```

Both output directories must be new. Saved mode accepts the original report and a new output directory; it uses the original report's tool and source identities. The Make targets are `test-x86-ext2-dir-emit` and `test-x86-ext2-dir-emit-verify`, with `EXT2_EMIT_GUEST_*` parameters in `tools/ext2_dir_emit_guest.mk`.

## Image and request coverage

| Case | Image bytes | Directory coverage per board | Coordinator calls |
| --- | ---: | --- | ---: |
| Real 1 KiB ext2 blocks | 8,388,608 | Complete root and lost+found walks, short output, partial prefix, bad cursor, invalid inode, short context, excess capacity | 11 |
| Real 2 KiB ext2 blocks | 8,388,608 | The same independent requests against its own locked image and debugfs reference bytes | 11 |
| Real 4 KiB ext2 blocks | 8,388,608 | The same independent requests against its own locked image and debugfs reference bytes | 11 |
| Maximum directory structure | 2,098,176 | Selected direct/single/double mapping boundaries, tail through EOF, short output, non-directory inode, short context, excess capacity | 9 |

The three real images come from the original complete e2fsprogs fixture archive. The maximum case is an independent raw-format model with a one-MiB directory and 1,024 permuted data blocks. This guest checks selected structure boundaries and tail continuation. The separate native mapper/coordinator campaigns cover its complete 1,026-record walk.

The outer walk obtains each next cursor from the actual guest context and requires positive progress. The fixed request plan contains input values only. The host independently calculates expected results from the original raw-image model or locked debugfs payload and the existing Python component references.

## Ownership and observation

The guest identity maps 32 MiB. Native code and the 256-KiB stack remain below 3 MiB. DMA starts at `0x400000`, the device context at `0x500000`, the image at `0x800000`, the 1,312,896-byte coordinator context at `0x1100000`, and the 32,768-byte output at `0x1400000`. The image, context and output have independent 64-byte guards. The complete context and output are reset to their specified initial bytes for each coordinator call.

Each call records the return value, authoritative cursor, whole context, whole output, surrounding guards, preserved registers, stack pointer and flags. The final trace additionally records the whole loaded image, device context, every native text byte including alignment, the original request plan and the stack-bottom guard. The observer compares all bytes covered by these regions. It requires exact guest completion, exit code 33, no faults and unchanged host disk contents. QEMU exposes the disk as read-only, and the privileged HIA snapshot owner performs the actual PCI, virtio and sector operations.

The five objects are each compiled twice and required to match byte for byte. The original native ordinary prelink gate admits the four ordinary objects, including their three provider imports. The privileged snapshot retains its separate original binding. Before every boot, both ELF64 and converted ELF32 load segments, all allocated sections, every original object text byte and each allowed `rel32` change are checked. The actual guest trace must contain the complete bound native text. Each provider edge is statically bound; individual dynamic calls to the three ordinary providers are not separately instrumented.

Five controls mutate the actual saved return, reserved context byte, output canary, loaded code and trace length. Every altered trace is refused without another boot. Saved verification repeats the original tool/source qualification, full artifact inventory, object and executable checks, native ordinary gate and complete observations.

## Failure history and scope

The first campaign stopped before starting QEMU. Its linker script placed a non-allocated metadata section before writable sections, causing GNU ld to create a writable load segment at address zero. The executable binding correctly refused it. That failed cohort retains ten subject compiler executions, one Core gate compilation, one native gate call and zero guests. The corrected script places metadata after allocated sections and gives the writable data segment an explicit byte. A separate real link-only check preceded the fresh successful campaign; neither old objects nor old counts were relabelled as the new execution.

This qualifies the stated immutable-image component and device composition. It leaves `default_runtime_integrated=false`, performs no filesystem writes, and keeps full Linux acceptance at `HOLD`. Descriptor lifetime, open-file-description cursor ownership, faultable user-copy rules, concurrency, default syscall routing and Linux filesystem mount behavior need their own integration and evidence.
