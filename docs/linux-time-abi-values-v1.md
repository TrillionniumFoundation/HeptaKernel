# Linux copied timespec / itimerspec ABI value operations (v1)

Independent native HIA value projections of original `kernel/time/time.c`
at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Existing time64
value math, normalization, validation and time conversion are different
operations. This candidate only transforms already supplied copied binary
values; it does not read/set a clock or a timer, access a real user pointer,
perform user copy, policy, or change live syscall dispatch.

All values are little-endian. Modern user `__kernel_timespec` is 16 bytes
(signed64 seconds and signed64 nanoseconds). Native `timespec64` is 16 bytes
on LP64 (8+8) but **12 bytes** on native i386 ILP32 (8+4). Old timespec32
wire is 8 bytes (signed32 seconds, signed32 nanoseconds). Pairs are exactly
two concatenated records (modern wire32, old wire16, native32 24, LP64 32).

| Export suffix | Input bytes | Output bytes | Original value operation |
|---|---:|---:|---|
| get64_lp64_native | 16 | 16 | native copy |
| get64_lp64_compat | 16 | 16 | original masks nsec to low32 **zero-extended**, does not sign-extend |
| put64_lp64 | 16 | 16 | native to modern wire |
| get64_ilp32 | 16 | 12 | native long truncation of nsec |
| put64_ilp32 | 12 | 16 | original signed long nsec sign-extension |
| get_old32_lp64 | 8 | 16 | signed32 sec and nsec sign-extension |
| put_old32_lp64 | 16 | 8 | original signed32 narrowing of both fields |
| get_old32_ilp32 | 8 | 12 | sec sign-extension, nsec32 preserved |
| put_old32_ilp32 | 12 | 8 | sec narrowing, nsec32 preserved |
| get_old_x32 | 16 | 16 | explicit original COMPAT_USE_64BIT_TIME raw-copy path |
| put_old_x32 | 16 | 16 | explicit original COMPAT_USE_64BIT_TIME raw-copy path |

The first nine functions also have corresponding `get_pair…` /
`put_pair…` two-record operations (20 exports in all). Old itimerspec32
always calls the original **internal** old32 helpers for each record, not the
public old single-timespec x32 raw-copy exception. Modern pair get applies
the same original compat nsec rule to each record. The original ordering is
interval followed by value. x32 raw-copy behavior uses an explicit value
profile only, not a live syscall/task ABI test.

All exact size-admitted bit patterns are accepted: invalid or negative
time/nsec values and historical Y2038 narrowing are not silently normalized
or rejected here. Such semantic checks are separate original Linux paths.
Invalid buffer shape returns unsigned -22 with no output write in this pure
borrowed-view adapter. Real partial user-copy fault behavior (including a
possible first-record write before second-copy failure) is not modeled or
claimed atomic.

## Actual validation

The oracle compiles the original time.c functions including the exact
get/put/single/pair wrapper branches. A local byte-copy adapter models only
already supplied, successfully copied values; no actual user address or
fault simulation. The actual C native/modern/old structures and pair
offsets are asserted, with source types pinned. Actual LP64 original C
GCC -O0 and -O2 directly run; real static ELF32 original C -O0 and -O2 each
compare all ILP32 result bytes under previously signed-and-hash-pinned
QEMU i386 10.0.13 user mode. Host ELF32 direct launch returns errno8; no
physical IA32 qualification is claimed. Altered expected bytes produce
actual ELF32 witness exit2. The freestanding harness only terminates a
normal process by test status, never a clock or time syscall.

Each cold native HIA build matches 20,870 exact byte cases across the 20
exports (12,510 LP64 and 8,360 ILP32 per original optimization), 120 exact
buffer-size no-write guards, and three compilable behavioral negative
mutants: compat zero-extension, signed32 boundary, and x32 raw-copy
offset. Two separate cold directories must produce byte-identical receipts.
An independent little-endian signed/unsigned model matches both original C
and HIA.

```sh
python3 tools/author_linux_time_abi_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/time-abi-values.hepta
cmp src/linux_time_abi_values_v1.hepta /tmp/time-abi-values.hepta
python3 tests/test_linux_time_abi_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --build /tmp/time-abi-qualification
```

Export prefix/suffix: `native_linux_time_abi_…_v1`.
Actual receipt: `compatibility/linux-time-abi-values-v1-local-receipt.json`.
