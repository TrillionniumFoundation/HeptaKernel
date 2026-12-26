# Linux x86 statfs ABI copied-value projections (v1)

Independent native HIA value transformations of exact original Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Existing VFS fstat/newfstatat
describe file metadata and are not statfs. This candidate projects only an
already-supplied kstatfs value image: no filesystem/device/path/file-descriptor
lookup, task or identity read, permission, copy_to_user, live syscall or
default dispatch.

| Export suffix (native_linux_statfs_…_v1) | Input bytes | Output bytes | Original value path |
|---|---:|---:|---|
| native64 | 120 | 120 | exact original size-equal memcpy |
| native64_statfs64 | 120 | 120 | exact original size-equal memcpy |
| compat32 | 120 | 64 | original selected upper32 checks, checked/narrow fields, zero spare |
| compat64 | 120 | 84 | original bsize/frsize checks, full 64-bit counters, packed layout, zero spare |
| native32 | 84 | 64 | original selected upper32 checks, C sign extension of 32-bit signed long bsize/frsize, zero spare |
| native32_statfs64 | 84 | 84 | exact original size-equal memcpy |

The original C native statfs/statfs64 shortcut copies the whole supplied
image when its size equals kstatfs. Spare bytes are **preserved** in that
case, not gratuitously cleared. Original differing-size conversions initialize
local output zero and preserve fsid's two exact 32-bit words. Packed
compat_statfs64 is 84 bytes, 4-byte aligned: no invented trailing padding.

Original compat32/native32 check f_blocks/f_bfree/f_bavail and f_bsize/f_frsize
for upper32 bits; f_files and f_ffree alone allow the exact full-width
0xffffffffffffffff sentinel, narrowing it to all ones. No check of f_type,
f_namelen or f_flags high bits is introduced. LP64 compat64 checks only
bsize/frsize, preserving all counters full width. Native i386 original
bsize/frsize are signed long, and promotion with the u64 counters means
negative 32-bit bit patterns fail the upper32 check. Other fields narrow by
the original assignments. Both success and -EOVERFLOW (unsigned -75) paths
match original C. Exact invalid input/output lengths return unsigned -22
prior to projection, with no output write even when supplied values would
also overflow. A pure buffer-shape refusal is not a model of real
copy_to_user/FS-error precedence.

## Actual validation

The original pinned C function bodies are extracted unchanged up to the
external copy step, where local prepared-byte observation replaces user copy.
The actual kstatfs/statfs/statfs64/compat layouts and offsets are asserted by C.
Original signed sentinel comparison is kept verbatim; the C build suppresses
only its signed-comparison warning, not behavior. LP64 C -O0 and -O2 run
directly. Real GCC -m32 -O0/-O2 static ELF32 original C witnesses validate
all exact native32 result and unchanged refusal bytes inside the actual
ILP32 code. The current host cannot launch ELF32 directly (errno8); these
witnesses run under the previously signed-and-hash-verified Debian QEMU
i386 10.0.13 user-mode binary, not physical i386 CPU qualification. Altering
one expected ILP32 output byte makes the original witness exit 2.
The harness uses normal process exit only, never filesystem statfs calls.

Two genuine native HIA cold builds each match 11,790 case results
(7,860 LP64 and 3,930 ILP32 cases per original optimization), including 4,688
overflow refusals, plus 36 buffer-shape no-write cases and three compilable
behavioral mutants. A second cold directory reproduces byte-identical receipts.
An independent byte model is checked against the C and HIA results.

```sh
python3 tools/author_linux_statfs_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/statfs-values.hepta
cmp src/linux_statfs_values_v1.hepta /tmp/statfs-values.hepta
python3 tests/test_linux_statfs_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --build /tmp/statfs-qualification
```

Source/Emulator identities: `compatibility/linux-statfs-values-v1-source-lock.json`.
Actual receipt: `compatibility/linux-statfs-values-v1-local-receipt.json`.
