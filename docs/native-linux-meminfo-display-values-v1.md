# Copied meminfo cached and page-to-KiB display values

These isolated arithmetic functions process supplied counts and an explicit
page-shift profile; they do not read memory counters, a live /proc file,
configuration or system information, and write no actual report or memory
state. No allocation, permission or production path changes.

Pinned Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` provides exact
`fs/proc/meminfo.c` Cached assignment and clamp, and `show_val_kb`, together
with the original vdso PAGE_SHIFT alias. For Cached the original unsigned
LP64 subtraction is converted to a signed-long bit pattern, then only the
final negative sign is clamped to zero. For show_val_kb the original unsigned
page shift wraps modulo 2^64. C private callbacks capture the numerical
argument of the original decimal-width call and check its original width
and suffix; they write no output stream. Three controlled compile-time
profiles CONFIG_PAGE_SHIFT=12,14,16 are evaluated under original C UBSan.
These profiles are an explicit finite adapter domain, not a claim that
other shifts are undefined. Non-roster shifts refuse as UINT64_MAX,
disjoint from roster-defined values (all multiples of at least 4).
No actual architecture or live configuration is inspected.

53,253 actual HIA calls agree with the independent wide model: 32,744
Cached and 20,509 KiB calls. Original C evaluates 98,232 Cached calls
(the same 32,744 per each of three profiles), and 9,579 defined KiB calls
(3,148 at 12, 3,136 at 14, 3,295 at 16). 10,930 KiB adapter domain
refusals are excluded from C. Actual native gate24 one object/two records/
no relocation; eight compiled semantic-mutant controls detected, two
malformed graph controls refused without output writes; actual loaded
machine code checked. Actual raw 872/968 bytes, conservative 6,736/7,024 both
<=16,384. Full 53,253 calls on actual protected 16 KiB host thread with
4 KiB caller reserve and two guard faults. This establishes only these
copied scalar values; whole Linux and production remain HOLD.

```sh
python3 -B tests/linux_meminfo_display_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-meminfo-display-values-v1.json`.
