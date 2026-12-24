# Linux copied compat rusage projection and who value gate (v1)

Independent original Linux value-only HIA adaptation of
`kernel/compat.c put_compat_rusage` and the selector condition in
`kernel/sys.c getrusage` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
It does not replace existing task getrusage sampling, accounting, mapped
copyout or default dispatch. No actual task, resource, identity, clock,
permission or user pointer is read; no real getrusage or usercopy is called.

The native LP64 supplied rusage is 144 bytes (two nested old-timeval
records with two signed longs each, followed by 14 signed long counters).
Compatibility rusage and actual native i386 rusage are 72 bytes (18
signed32 fields). Original C structs, nested offsets and last-field
offsets are asserted. Original compat memset is retained in the C oracle;
the layout has no padding, and every one of its 18 fields is assigned.
All input signed64 patterns narrow to low32 two's-complement bits
independently, including negative values and high bits. No timeval
normalization, overflow refusal or counter policy is introduced.

| Export | Exact input | Exact output | Pure behavior |
|---|---:|---:|---|
| native_linux_compat_rusage_values_v1 | 144 | 72 | original supplied LP64 to compatibility copied values |
| native_linux_compat_rusage_checked_values_v1 | 148 | 72 | signed32 who then supplied LP64 record; original who condition first |
| native_linux_rusage_ilp32_copied_values_v1 | 76 | 72 | signed32 who then supplied native32 record, exact native copy |
| native_linux_rusage_who_value_v1 | 4 | no output | original who condition alone, status 0 or -22 |

Exact original signed32 selector values SELF=0, CHILDREN=-1, THREAD=1
are admitted; RUSAGE_BOTH=-2 is an internal wait4 value, **not** admitted
for original getrusage. All other selectors refuse. The combined input
layouts prefix the already supplied value record; no sample is actually
acquired, and invalid selectors refuse before reading any record field.
Wrong exact buffer lengths also return unsigned -22 with no output write.
No user pointer fault, provider permission or original live syscall
execution is implied. There is no duplicate LP64 native getrusage route.

The actual original compat C function and native selector condition are
compiled verbatim with a local copied-value surrogate, plus original native
raw copy composition with an explicit supplied record. The original C
reference executes directly in LP64 GCC -O0/-O2. Actual native32 and who
ELF32 original C witnesses compile -m32 -O0/-O2 and execute via the
signed-and-SHA-verified QEMU i386 10.0.13 user mode; direct ELF32 launch
fails errno8 on this host, not a claim of physical IA32. The actual ELF32
reference rejects a changed expected byte with exit2. The harness only
terminates its ordinary process by test status, never invokes a getrusage
API syscall.

Each genuine HIA cold build matches 9,764 independent case groups across
four exports: 7,512 original LP64 cases per optimization and 5,260 original
ILP32 cases per optimization (3,008 who cases are common to both original
widths). 6,005 selector refusals return -22, and all 21 shape guards
leave output unchanged. Three compilable behavioral mutants detect wrong
children selector, wrong low-field stride and wrong 32-bit record offset.
Two independent cold directories replay complete byte-identical receipts.
The signed-byte model checks both original C and the actual native HIA.
One already published exact read helper source is bound at author time;
the original helper source is unchanged.

```sh
python3 tools/author_linux_rusage_compat_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/rusage-compat.hepta
cmp src/linux_rusage_compat_values_v1.hepta /tmp/rusage-compat.hepta
python3 tests/test_linux_rusage_compat_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --build /tmp/rusage-qualification
```

Actual receipt: `compatibility/linux-rusage-compat-values-v1-local-receipt.json`.
