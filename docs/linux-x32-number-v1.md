# Linux x32 syscall number classification (candidate v1)

A pure ordinary-user-mode value function authored in HIA from the fixed Linux
source commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It **does not**
dispatch, execute, authorize or implement any syscall. No entry register,
hardware, task configuration, tracing or seccomp behavior is changed. The
existing default syscall request and dispatch modules remain unchanged.

Input is exactly 16 little-endian bytes: raw RAX value (u64), explicit feature
flag (u64, 0 or 1). Output is exactly 8 bytes on success: status in upper 32 bits,
zero-based x32 table index in lower 32 bits. Invalid lengths or flag return
unsigned encoding of -22 with no output write. The feature argument is an
explicit model input, not a read of live CONFIG_X86_X32_ABI.

| Status | Meaning | Index |
|---|---|---|
| 0 | outside x32 number range | 0xffffffff |
| 1 | x32 number in range but feature disabled | original canonical index |
| 2 | original common named symbol | canonical index |
| 3 | original x32-special named symbol | canonical index |
| 4 | original named row with no native entry | canonical index |
| 5 | hole / no x32 source row | canonical index |

The original assembly sign-extends the low 32 bits; the original scalar x32
entry subtracts __X32_SYSCALL_BIT from an unsigned long, then tests the generated
X32_NR_syscalls bound. This project's equivalent low32 value check is
[0x40000000, 0x40000000+548). The raw upper 32 bits are ignored. This is only
classification of the entry number before any syscall-enter transformations;
it does not attempt to describe the post-policy number, x64 priority or any
live task's ability to use x32. The generated common+x32 table has 333 common
symbol-named rows, 36 x32-specific symbol-named rows, six named rows without
native entries (181–185, 212), and 173 holes; native64-only numbers are not
promoted to the x32 set. Symbol-named is not a claim that an implementation is
linked, usable, authorized or equivalent to another ABI.

## Reproduction

Use the original Linux source checkout at the declared commit; the lock
checks eight original files by byte count, SHA-256 and Git blob SHA-1. Use
the existing ordinary disjoint selfhost compiler with the lock's SHA-256;
do not substitute another backend silently. No live syscall or kernel boot is
needed, and no default entrypoint is redirected.

```sh
python3 tools/author_linux_x32_number_v1.py --linux-root /path/to/pinned-linux --output /tmp/x32.hepta
cmp src/linux_x32_number_v1.hepta /tmp/x32.hepta
python3 tests/test_linux_x32_number_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --build /tmp/x32-qualification
```

The independent C scalar projection uses the actual pinned upstream
syscallhdr.sh / syscalltbl.sh generators, then extracts named numbers and
compiles the generated symbol table with GCC -O0 and -O2. It does not reuse the
HIA bit masks. Two genuine HIA cold builds must match exact native object
bytes and C outputs for every exhaustive in-range number, range boundaries,
native64/negative values, high32 aliases, and deterministic random input.
Invalid lengths/flags must not write, including misaligned buffers. Four
compilable mutants must disagree with the independent original oracle.
Current actual receipt: `compatibility/linux-x32-number-v1-local-receipt.json`.
