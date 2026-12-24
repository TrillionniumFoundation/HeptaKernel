# Linux itimerval native/compat copied values (v1)

Six ordinary native HIA value-only projections from original Linux
`kernel/time/itimer.c` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This is independent of the
existing timespec/itimerspec ABI copied-value conversion and time64 arithmetic:
the original itimerval API transforms microseconds to/from nanoseconds and
validates input timevals. No timer creation/setting/getting, task or clock
read, scheduling, identity, real user pointer, actual usercopy, or default
dispatch is implemented.

| Export suffix after native_linux_itimerval_ | Input bytes | Output bytes |
|---|---:|---:|
| get_lp64_v1 | 32 | 32 |
| put_lp64_v1 | 32 | 32 |
| get_compat32_v1 | 16 | 32 |
| put_compat32_v1 | 32 | 16 |
| get_ilp32_v1 | 16 | 24 |
| put_ilp32_v1 | 24 | 16 |

The first record is interval; the second is value. Each consists of signed
seconds and signed microseconds (wire timeval) or signed seconds and signed
nanoseconds (native timespec64) in little-endian field widths. Native LP64
pair is 32 bytes, native ILP32 timespec64 pair is 24 bytes, old native
ILP32 or compat timeval pair is 16 bytes.

Original `get_itimerval` / `get_old_itimerval32` explicitly validate
**value before interval** using signed sec>=0 and unsigned-long usec<1,000,000.
Only when both are valid do they assign copied seconds and usec*1000.
Negative usec, sec and usec=1,000,000 are refused; no output byte is written.
Candidate exact buffer-length refusal is also unsigned -22 and precedes
content checks. This is a pure copied-value boundary, not a model of
actual user-copy error precedence.

Original put functions do not validate or normalize the supplied native
values: seconds narrow by the actual output width and nsec/1000 uses
**signed C division toward zero**, then narrows. Negative submicrosecond,
negative nonmultiples and signed minimum bit patterns are explicitly
covered; this is not the floor normalization of ns_to_kernel_old_timeval.
Original pair layout and signed casts are preserved.

The actual oracle uses original C function bodies verbatim with only a
local copied-byte surrogate, not actual user address access. Native and
compat struct sizes and pair offsets are C-asserted. LP64 GCC -O0/-O2 run
directly, and genuine ILP32 original GCC -m32 -O0/-O2 static ELF32 witnesses
run under the signed-and-SHA-verified QEMU i386 10.0.13 with verified official
GCC multilib libgcc.a. Physical host ELF32 launch fails errno8 and is not
claimed qualified. A changed expected byte makes the actual original
ILP32 witness exit2. Freestanding harness ordinary process termination does
not call an itimer/timer syscall.

Each genuine cold native HIA build matches 6,504 cases across all six
exports (4,336 LP64 and 2,168 ILP32 per original compiler optimization),
including 2,151 original content refusals with no output write, plus
36 exact-buffer no-write guards. Four compilable behavioral mutants
detect upper-usec, negative sec, signed divisor and wrong negative
rounding. Two independent cold directories produce identical receipt bytes.
An independent signed-byte model agrees with original C and HIA.
Author-time byte helper and divide helper reuse is bound to two already
published exact HIA source identities; they are not changed by this batch.

```sh
python3 tools/author_linux_itimerval_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/itimerval-values.hepta
cmp src/linux_itimerval_values_v1.hepta /tmp/itimerval-values.hepta
python3 tests/test_linux_itimerval_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --libgcc32 /path/to/pinned-libgcc.a --build /tmp/itimerval-qualification
```

Actual receipt: `compatibility/linux-itimerval-values-v1-local-receipt.json`.
