# Native i386 and IA32 successful stat64 copied-value projections

Two independent ordinary native HIA value projections from original Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. These cover
`fs/stat.c cp_new_stat64` for native i386 and
`arch/x86/kernel/sys_ia32.c cp_stat64` for x86_64 IA32 emulation.
They do not access a filesystem, device, file descriptor, identity,
namespace, user address, permissions or actual syscall path.
Previously qualified native LP64 stat/fstat, statx and compat_stat remain
separate and unchanged.

| Export | Input | Output |
|---|---:|---:|
| native_linux_stat64_ilp32_values_v1 | 180 (172-byte native i386 kstat + 8 already mapped ID bytes) | 96 |
| native_linux_stat64_ia32_values_v1 | 200 (192-byte native LP64 kstat + 8 already mapped ID bytes) | 96 |

Both inputs explicitly append already mapped numeric UID/GID u32 values
rather than infer them from raw kuid/gid. No mapping is implemented.
Original cp_stat64's SET_UID/GID targets full32 fields; both UID16 on and
off actual C compilation yield the same supplied values. No real fallback
or namespace value is read. Original huge_encode_dev uses pure supplied
dev_t bit encoding; both ino64 and the historical broken __st_ino low32
copy are written, size/blocks retain full64 bits, remaining fields narrow
exactly as original C. Native and emulation wire layout both are 96 bytes
with actual original C struct size and offsets asserted.

## Important original write-set distinction

Native i386 cp_new_stat64 calls original INIT_STRUCT_STAT64_PADDING:
explicit four-byte pad0 (offsets 8–11) and pad3 (40–43) become zero.
The original x86_64 IA32 successful cp_stat64 writes individual fields
and **never writes these eight pad bytes**. The HIA IA32 projection leaves
them exactly as supplied in its ordinary owned output allocation,
including arbitrary nonzero old values; it does not silently zero
them or invent source bytes. Tests exercise identical numerical inputs
with two distinct initial destination states: native32 outputs are
identical, IA32 results differ only in those eight original untouched bytes.
Every named field is written, and all other bytes are exact.

The local C IA32 oracle maps original successful unsafe_put_user field
assignments to explicitly supplied local record memory, not actual user
memory accesses or access-begin/end execution. The original real user
fault/partial-write/error path is outside this pure candidate; it never
claims physical atomicity, permission or hardware access. Native32 copy
observation similarly uses local memory. Exact wrong input/output shape
returns unsigned -22 before any output write; this is the pure borrowed
view boundary, not a new Linux syscall result.

## Real qualification

Pinned original stat64 definitions, original padding macro and original
C field assignments compile under actual LP64 GCC -O0/-O2 with both
UID16 profile settings, and actual native i386 static ELF32 GCC -m32
-O0/-O2 witnesses run via signed-and-SHA-verified QEMU i386 10.0.13
user mode. Host direct ELF32 launch fails errno8, so no physical
IA32 qualification. The freestanding original ELF32 witness deliberately
altering an expected native pad byte actually exits2; it only exits an
ordinary process status and never invokes stat64. Independent byte model
checks original C and actual two genuine HIA cold native builds at all
3,574 groups (1,772 ILP32 per original optimization; 1,802 LP64 per original
optimization and UID16 setting). 12 no-write shape guards, five compiled
negative mutants including gratuitous zeroing of IA32 pads, wrong native
pad offset, full inode narrowing, wrong device encoding and raw mapped-ID
substitution. Two independent cold directories yield exact receipt bytes.

```sh
python3 tools/author_linux_stat64_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/stat64-values.hepta
cmp src/linux_stat64_values_v1.hepta /tmp/stat64-values.hepta
python3 tests/test_linux_stat64_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --build /tmp/stat64-qualification
```

Actual receipt: `compatibility/linux-stat64-values-v1-local-receipt.json`.
