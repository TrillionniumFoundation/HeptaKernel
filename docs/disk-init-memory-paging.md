# First allocation and user paging in HIA

The optional x86-64 disk-init image replaces the assembly sequence between
phase 2 and the CR3 activation site with a call to
`native_disk_init_memory_paging`. The caller still supplies three disjoint
writable views. It takes the existing fatal branch for every nonzero 64-bit
result. Only success can reach CR3 reload and PIC activation. The original
bootstrap identity map, admission, privilege transitions and device paths
remain in place.

## Ownership

The startup view contains 184,240 bytes. Its last byte immediately precedes
the boot stack. The counter view and paging receipt each occupy 32 bytes
beyond the live stacks. Invalid lengths return −22 before any provider
runs. View validity, exclusive access and single-BSP startup remain caller
obligations.

| Startup offset | Bytes | Use |
|---|---:|---|
| 8,112 | 61,504 | PMM metadata, work and first user claim |
| 57,264 | 320 | Paging request including first-claim output from offset 57,328 |
| 126,896 | 24,576 | Page tables |
| 167,856 | 16,384 | Read-only boot work |

The coordinator lends the disjoint boot and PMM ranges to
`native_disk_init_memory_start`. After both loans end, it propagates the
full status on failure. Success alone passes the complete startup view and
receipt to `native_disk_init_paging_start`. The request overlaps the earlier
mutable PMM range, so the sequence of loans matters. A paging failure
preserves the earlier allocation and its observations.

## Reproduction

Use the kernel-tlb, disjoint and core compilers pinned by the repository
locks. Use the qualified QEMU launcher and fresh output directories.
The [observer profile](disk-init-boot-observe.md) lists host prerequisites.

```sh
python3 -I -S -B tests/test_disk_init_memory_paging.py \
  --memory-compiler "$DISJOINT" --core-compiler "$CORE"
python3 -I -S -B tools/build_disk_init_boot_observe.py \
  --compiler "$COMPILER" --memory-compiler "$DISJOINT" --core-compiler "$CORE" \
  --output build/memory-paging
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/memory-paging --qemu "$QEMU" --output build/memory-guests
python3 -I -S -B tests/test_guest_disk_init_boot_observe.py \
  --build build/memory-paging --qemu "$QEMU" --output build/memory-guests --replay
python3 -I -S -B tests/test_disk_init_boot_observe_controls.py \
  --build build/memory-paging --output build/memory-guests
```

The builder compiles the new source twice, admits eight HIA objects with
16 ABI records and eight relocations, checks the exact transport and
resolved provider calls in both images and reruns all four stack proofs.
The original frame bridge gives 104 native objects, 30 direct assembly calls
and 132 external native calls. The new path consumes 19,856 bytes including
its call. Boot still peaks at 20,272 bytes and requires 64,912 of 65,536
under the existing policy. A replacement frame bridge and its SHA-256 can
be supplied independently. Omitting `--compiler` retains the previous phase
writes for a standalone coordinator build. The guest test above requires
the observer.

The host differential suite makes 128 guarded comparisons with the same
two providers called separately. It compares status and every byte after
success, malformed inputs, exhausted memory and busy storage, varying
counter wrap and hardware page bits. Another 15 cases exercise invalid
lengths, including high bits.

Eight fresh boots cover PC and Q35 with exit(42), UD2, bad ELF magic and
ET_DYN rejection. All reach this coordinator before exec. Each trace must
contain six native entries and six returns in order, with exact argument
registers, stack pointers and status. The checker rejects extra trace
records, including a repeated translation block. Replay requires the saved
raw QMP exchange and checks the stopped guest observations. The 28
negative controls exercise caller instructions, register corruption,
trace order and case identity. Provider failures are tested on the host.

This candidate relinks frozen predecessor objects. Default adoption,
parallel startup and general Linux compatibility remain open.
