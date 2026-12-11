# Native HIA FLUSH and clean restart evidence

The authoritative ordinary campaign passes **four fresh guests** on PC and Q35.
Each board runs a writer followed by a new reader process on the same unchanged
backing file. Across both boards, the HIA driver completes **54 requests: 30 reads,
12 writes and 12 FLUSH requests**. All 15,360 read payload bytes and complete
65,536-byte disk comparisons after all four guests agree with the independent
initial-data-derived model. The 262,144-byte comparison total counts the two
distinct disks after each role, rather than four distinct disks.

## Evidence and bindings

`summary.json` identifies `campaign/report.json` in `originals.tar.xz` as the
authoritative report. All 84 report artifacts, 15 source inputs and their copies,
and eight tool identities were independently reread. Both ELF32/ELF64 writer and
reader images bind the complete native text and actual call target to allocated
load segments. The independent observer has no virtio-register or PCI-data write
implementation. Both images were frozen before either random disk seed existed.

All 58 initialization/completion records were independently parsed. The 3,569
native calls and matching returns include 3,511 poll calls; the latter are
timing-dependent. Each writer makes 24 requests and each reader makes three.
There is no ring-position wrap or 16-bit index rollover credit.

Every FLUSH has header type 4, reserved word zero, sector zero, descriptor chain
0 to 2 and a cleared descriptor 1. Its complete 512-byte payload is unchanged
from the preceding completion. Legacy used lengths remain diagnostics, not
completion success conditions.

The writer-final, reader-initial and reader-final identities preserve the path,
device number, inode, size and complete content hash. The Python harness does
not rewrite, copy, replace or explicitly fsync that disk after seed creation.
QEMU's backend flush handling remains enabled: the file and raw nodes both set
`no-flush=false`, the file backend uses `aio=threads`, direct I/O is false and
device write caching is on. The full commands are retained.

## Preserved history and limits

The capsule retains the original queue-eight compile-only candidate, the corrected
queue-1,024 compile-only candidate, and the integrated build-only campaign. All
receive zero runtime credit. The original legacy driver and ABI remain unchanged.
Twenty-one inherited functions remain byte-identical in the FLUSH derivation;
five contain the declared changes and two preparation helpers are added.

Pinned QEMU block-device, block-layer and file-backend sources and their review
are archived. They explain the intended flush path; source-version identity is
not a reproduction of the Debian runtime package build. Every archived file was
reread against its original, and `artifact-manifest.json` identifies all members.

This qualifies completed guest FLUSH requests and clean emulator restart
readback. It does not isolate FLUSH necessity or establish crash consistency,
physical durability, power-loss recovery, filesystem recovery, SMP, interrupts,
general DMA ownership or default-boot adoption. No full-scope obligation is
closed, and whole-project acceptance remains **HOLD**.

The complete interface, local results and reproduction command are in
[`docs/native-virtio-blk-flush.md`](../../docs/native-virtio-blk-flush.md).
Remote CI reproduction is separate from this local capsule.
