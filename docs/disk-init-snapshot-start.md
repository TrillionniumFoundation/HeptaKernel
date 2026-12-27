# HIA staged virtio startup

Add `--snapshot-start` to a boot-observe build with `--snapcall-compiler` and its existing snapshot and resource prerequisites. Omitting the option retains the original reader. This does not change the default kernel.

The pinned kernel-tlb compiler consumes the original HIA driver with a small coordinator from `src/disk_init_virtio_start.inc.hepta`. The three private functions inherit their original blocks and terminal failure calls. Probe succeeds only with the checked PCI I/O base from 256 through 65508. Every probe refusal remains a full-width negative code. Reset and negotiation precede queue setup. A failed stage returns immediately. The ordered register reads, writes, reset budget, barriers, DMA clear, capacity double read and final publication remain in the original blocks.

Run the host checks against any existing Snap-call build.

```sh
python3 -I -S -B tests/test_disk_init_snapshot_start.py \
    --build "$SNAPCALL_BUILD" --compiler "$KERNEL_COMPILER"
```

The interpreter compares the ordered effects and final modeled device state on 37 paths including the last successful reset poll and the timeout. It models provider calls. Actual port instructions run only in the guest. A separate check rebuilds the original snapshot, compiles the staged reader twice, decodes 5530 instructions, and compares all 30 surrounding functions after resolving direct calls. Both linked images must contain the selected text verbatim. The original reader remains available for independent replay checks.

The previous 4608-byte initialization frame becomes a 752-byte coordinator with sibling frames of 2288, 1520 and 2048 bytes. With the block-local memory and ELF providers, the measured boot stack bound drops from 16816 to 15632 bytes and the required allocation drops from 54544 to 50992. The longest boot chain now reaches ELF page planning. This is a static bound on the tested synchronous path.

The PC and Q35 traces check all four private entries and returns, including the verified I/O base of 0xc000, stack and frame pointers, argument and result storage, and CR3. Short media still initializes the device before failing capacity validation. Low-memory refusals skip the entire reader. Existing guest and replay commands need no extra flags. This qualification covers only the existing legacy virtio configuration. Full Linux acceptance remains on hold.
