# Linux x86 times / tms supplied-value projections (v1)

Six independently native HIA value entrypoints sourced from Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. This is separate from scheduler
cputime adjustment (which produces sampled/adjusted nanoseconds) and existing
native LP64 jiffies conversion. No live CPU, task, clock, jiffies, identity
read, user pointer, syscall return handling or default dispatch is implemented.
The caller supplies explicit immutable numerical values; this does not
establish the availability, coherence or permission of a live sample.

All words are little endian. Original x86 USER_HZ and COMPAT_USER_HZ are
fixed at 100. The original native/compat tms structures have four signed
clock_t values (32/16/16 bytes for LP64/native i386/compat). Original
Kconfig.hz selects exactly 100, 250, 300 or 1000 for timer frequency.

| Export suffix after native_linux_times_ | Input bytes | Output bytes | Rule |
|---|---:|---:|---|
| nsec_to_clock_t_v1 | 8 | 8 | unsigned nsec / 10,000,000 |
| tms_lp64_from_ns_v1 | 32 | 32 | four independent original do_sys_times assignments to native LP64 clock_t |
| tms_ilp32_from_ns_v1 | 32 | 16 | same four divisions, then native signed-long 32-bit narrowing |
| tms_lp64_to_compat_v1 | 32 | 16 | original same USER_HZ branch, signed compat_clock_t narrowing |
| compat_jiffies_return_lp64_v1 | 16 | 8 | explicit raw jiffies and HZ; original ((unsigned long)x*100) / HZ |
| native_times_return_ilp32_v1 | 16 | 4 | explicit raw jiffies64 and HZ; original jiffies_64_to_clock_t then native signed-long cast |

The original compat jiffies macro multiplies modulo 2^64 **before division**,
distinct from native jiffies_64_to_clock_t at different HZ. The native i386
return uses the original HZ=100 identity branch, otherwise original rounded
TICK_NSEC=(1,000,000,000+HZ/2)/HZ, modulo-2^64 multiplication, and division
by 10,000,000; only then does the native signed-long 32-bit cast take
effect. No fictitious native i386 CONFIG_COMPAT macro eligibility is claimed.
Native LP64 clock_t return math is already covered by the existing main
value component. All supplied numeric bit patterns are evaluated. HZ must
be one of the four exact active Kconfig values, not a truncated u32.
Wrong exact buffer sizes or invalid HZ return unsigned -22 without output
write; these are pure adapter guards, not syscall policy.

## Actual qualification

The reference includes exact original nsec_to_clock_t, jiffies_64_to_clock_t,
clock_t_to_jiffies, clock_t_to_compat_clock_t, compat jiffies macro and
do_sys_times/compat tms assignments with local sample values only. Actual
native/compat struct sizes and offsets are C-asserted. Four original HZ
configurations compile directly in GCC LP64 -O0/-O2; four actual static
ELF32 C original configurations -O0/-O2 run under previously
signed-and-SHA-verified Debian QEMU i386 10.0.13. The host refuses direct
ELF32 launch with errno8. The 32-bit ordinary C division links the actual
official GCC14.2 multilib libgcc.a, recovered from the same signed Debian
package index and SHA-verified; no replacement division algorithm is used
for original C. The original ELF32 witness with an altered expected byte
actually exits 2. The test harness terminates an ordinary process only;
it never reads a real clock.

Each of two genuine native HIA cold builds matches 16,284 case groups;
LP64 original -O0/-O2 each checks 9,652 and actual ILP32 each checks 7,836
(the 1,204 scalar nsec cases are checked in both original widths). 60
no-write shape/HZ guards, three independently compiled negative mutants.
The first attempted multiply-by-101 mutation at raw UINT64_MAX was hidden
by integer division for HZ300; the counted negative uses raw 2^63 where
the modulo product changes visibly. Both original C outputs and independent
Python integer model agree with HIA; two cold directories reproduce the
complete receipt byte-for-byte.

```sh
python3 tools/author_linux_times_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/times-values.hepta
cmp src/linux_times_values_v1.hepta /tmp/times-values.hepta
python3 tests/test_linux_times_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --qemu-i386 /path/to/pinned-qemu-i386 --libgcc32 /path/to/pinned-libgcc.a --build /tmp/times-qualification
```

Actual receipt: `compatibility/linux-times-values-v1-local-receipt.json`;
all original sources and tool identities in its adjacent source lock.
