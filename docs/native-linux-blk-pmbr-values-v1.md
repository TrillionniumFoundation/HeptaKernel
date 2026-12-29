# Linux copied-memory protective-MBR classification and last LBA

This ordinary LP64 HIA candidate qualifies the pure numeric
`last_lba` and copied-buffer return classifications of
`pmbr_part_valid` / `is_pmbr_valid` from pinned
`block/partitions/efi.c`. It never reads/writes a disk, changes a
partition table, mounts anything, accepts a real image for execution,
or accesses any device. Test records are synthetic copied byte arrays.

The 536-byte input contains a 24-byte LE scalar prefix (sector count,
logical block size, normalized record-present 0/1), followed by exactly
512 copied bytes. Sector count must be <= INT64_MAX/512 so the original
signed byte shift is defined; logical size is nonzero u32. The 16-byte
output contains last LBA and original PMBR classification (invalid=0,
protective=1, hybrid=2). The original zero quotient minus one wraps to
UINT64_MAX. Invalid outer shape or numeric domain returns u64 -EINVAL
and leaves output untouched. Valid buffers must be separate.

The original packed MBR record layout is compiled exactly in the C
fixture and checked with static offset/size assertions. Signature,
type 0xEE, starting LBA 1 and hybrid/nonzero type classification are
preserved. The size mismatch is only an original debug warning;
warning side effects are outside this return-value gate. The copied
parser is not a complete GPT parser, and does not modify any image.

Last-LBA uses a genuine typed ordinary HIA import of canonical
`native_linux_div_u64_scalar_v1` from math PR #442 commit
`ef8a05240f1408792324d1036584e69fb1ed2fb1`. The caller/provider's
independent ELF builds, exact qualified provider identities and
R_X86_64_PLT32 relocation are checked. Both link orders compare original
GCC O0/O2 complete scalar functions and independent Python byte-array
model. Missing provider link and same-name wrong arithmetic witness
are tested. Replay:

```sh
python tests/test_linux_blk_pmbr_values_v1_native.py \
 --compiler /path/to/qualified-disjoint-compiler \
 --provider /path/to/exact-linux_div_u64_scalar_v1.hepta \
 --build /path/to/empty-build --original /path/to/pinned-source-files
```

The original directory contains five pinned basenames. This is copied
memory arithmetic only, with no real partition or production integration.
