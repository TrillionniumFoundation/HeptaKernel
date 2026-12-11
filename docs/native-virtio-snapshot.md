# Native HIA sector snapshot owner

`src/x86_virtio_blk_snapshot.hepta` owns initialization, sector submission,
completion polling and the payload-copy loop for a bounded disk snapshot. It
uses the existing [legacy block driver](native-virtio-blk-legacy.md) unchanged.
The assembly boot observer calls this owner once; it does not implement the
per-sector I/O loop.

The five-scalar entry is:

```text
f0(snapshot_address, snapshot_bytes, first_sector, sector_count, poll_budget) -> u64
```

The snapshot address must be `0x800000`, the sector count must be between one
and 16,384, and the buffer length must equal `sector_count * 512`. A per-sector
poll budget between one and 1,000,000 bounds each pending request. The exclusive
caller reserves up to eight MiB starting at that address, disjoint from code,
stack, the existing `0x400000` DMA reservation and the `0x500000` driver context.
The context must be zero before the first call. The original driver ownership,
identity mapping, coherent memory, interrupt and direction-flag requirements
still apply.

The return is zero only after all requested sectors have completed and their
bytes have been copied. Shape and overflowing extent errors return `-EINVAL`,
encoded modulo 2^64. A capacity check after initialization rejects a range past
the end of the device. Driver failures propagate unchanged. A pending request
that consumes its polling budget returns `-ETIMEDOUT`.

A failed call can leave a partially copied snapshot. It is never a valid
filesystem input. In particular, timeout retains the outstanding request and
DMA ownership; the caller must not recycle those resources or assume a reset
has occurred. This owner supplies no timeout recovery, hotplug, concurrency,
partition discovery or live-cache coherence. A successful snapshot is stable
only under the exclusive-device contract; it is not an atomic snapshot of a
concurrently changing disk.

## Compilation and qualification

The locked `kernel-tlb.v1` compiler has no external-import contract for this
profile. `tools/build_hia_virtio_snapshot.py` mechanically appends the original
driver source, removes its repeated program header and renames its entry
definition to `snapshot_block_driver`. All driver instructions, helper
functions and constants remain unchanged. The resulting complete HIA input is
compiled twice with an empty `PATH`, and both ELF objects must match exactly
and contain no unresolved symbols. Complete input bytes and source digests are
retained.

```sh
python3 -B tests/test_virtio_snapshot_admission.py \
  --compiler-dir /path/to/qualified/kernel-compiler \
  --output build/virtio-snapshot-admission
```

This host test exercises only requests rejected before privileged I/O. It does
not qualify device execution. The separate ext2 guest campaign binds the
compiled object to its boot image and checks complete real-device snapshot
bytes on PC and Q35. Its actual result must be read from that campaign's
receipt; the compilation report deliberately says `runtime_qualified: false`.
General block storage and full Linux acceptance remain **HOLD**.
