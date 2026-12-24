# Linux rlimit native / compat / historical value projections (v1)

Nine pure HIA value entrypoints sourced from pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, independent of the existing
`linux_data_rlimit` business predicate. No system-resource access, task access,
limit application, permission, side effect, copy_from_user/copy_to_user,
or live dispatch is implemented. This is not getrlimit/setrlimit/prlimit
execution. No check of cur<=max is introduced: the original conversion
fragments operate on copied values independently, while resource policy belongs
to the unimplemented surrounding syscall.

Each entry consumes exactly two packed little-endian words in its specified
input width and returns exactly two words in the specified output width.
Original LP64/ILP32 native struct, compat_rlimit and rlimit64 sizes and offsets
are C-asserted; there is no padding within any two-word layout. Invalid exact
buffer lengths return unsigned -22 without writing any byte.

| Export suffix (native_linux_rlimit_…_v1) | input bytes | output bytes | original value rule |
|---|---:|---:|---|
| compat32_to_native64 | 8 | 16 | 0xffffffff sentinel becomes 0xffffffffffffffff, else zero-extend |
| native64_to_compat32 | 16 | 8 | saturate at 0xffffffff |
| native64_to_old_compat32 | 16 | 8 | saturate at 0x7fffffff |
| native32_to_old_native32 | 8 | 8 | saturate at 0x7fffffff |
| native64_to_old_native64 | 16 | 16 | saturate at 0x7fffffff |
| native32_to_rlim64 | 8 | 16 | native ULONG_MAX sentinel maps to RLIM64_INFINITY |
| rlim64_to_native32 | 16 | 8 | explicit original >= ULONG_MAX infinity branch, equivalent value saturation |
| native64_to_rlim64 | 16 | 16 | original native infinity maps to equal RLIM64_INFINITY; all bits preserved |
| rlim64_to_native64 | 16 | 16 | original equality infinity branch or unsigned long cast; all bits preserved |

The old conversions describe the original conditional C fragment, not the
availability of a specific syscall number in any live kernel. Value-equivalent
sentinel branches are not claimed to distinguish internal execution. Each
entry retains original field order and separate width.

## Actual original C dual-width qualification

The C oracle extracts original compat set/get and old clips and the complete
rlim64_is_infinity/rlim_to_rlim64/rlim64_to_rlim functions, using exact original
native and compat struct definitions and macros. GCC -m64 -O0 and -O2 produce
ordinary LP64 C shared value references. GCC -m32 -O0 and -O2 produce actual
statically linked ELF32 i386 original C programs, including actual
BITS_PER_LONG=32 and unsigned long casts; each checks all ILP32 expected value
words internally. This host's direct ELF32 process launch returned Errno 8
(Exec format error). The actual original ELF32 programs instead ran as
ordinary user-mode programs under SHA-pinned QEMU i386 10.0.13; this is real
32-bit instruction execution in an emulator, **not physical IA32 hardware
qualification**. The freestanding harness exits with its test status only;
no rlimit resource syscall is invoked. A changed expected word actually
makes the original 32-bit witness exit 1.

Per two cold native HIA builds: 35,676 pair cases across the nine exports
(24,366 LP64 per original optimization, 11,310 ILP32 per original optimization),
54 no-write exact length guards, three compilable negative mutants. Independent
integer model and original C values agree with HIA. Two separate cold work
directories must produce byte-identical receipts.

The QEMU package was restored from the pinned Debian signed snapshot.
InRelease verified via sqv against Debian archive keyring, the uncompressed
Packages SHA matched signed InRelease, the package SHA matched the advertised
index, and only the exact qemu-i386 binary was extracted. All expected
identities are in the source lock.

```sh
python3 tools/author_linux_rlimit_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/rlimit-values.hepta
cmp src/linux_rlimit_values_v1.hepta /tmp/rlimit-values.hepta
python3 tests/test_linux_rlimit_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --build /tmp/rlimit-qualification
```

Actual evidence: `compatibility/linux-rlimit-values-v1-local-receipt.json`.
