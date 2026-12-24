# Native immutable Linux lowmem reserve matrix proposal

Source identity: Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The original
`setup_per_zone_lowmem_reserve` matrix calculation is evaluated
on copied values. The output is one requested cell, not an actual
zone write. The original C fixture uses the full source function and
its original `calculate_totalreserve_pages` callback on the inherited
private local node/zone fixture. Trace callbacks do not emit events;
no live zone, sysctl or global value is accessed or changed. The two
configurations use original 2-zone and 5-zone enumerations.

The immutable 312-byte little-endian input is 39 u64 words:
mode (0 proposed cell, 1 validity), zone type count (2 or 5), source i,
target j, five managed-pages words, five signed-int sysctl ratios
represented as unsigned nonnegative words, and 25 old reserve
bit-patterns (five rows of five columns). i and j must be active
zone indices. All active ratios are validated in 0..INT_MAX, from
the original min-zero sysctl table. Inactive row/ratio values are
not consumed. Original defines only j>i updates; j<=i returns
the copied old cell unchanged. For an update, the original clear
condition is ratio==0 or managed[i]==0. Otherwise the numerator
is the cumulative unsigned managed pages from i+1 through j,
with source-consistent u64 wrap, divided by the positive ratio.
The quotient's stored signed-long representation is returned
as its exact u64 bit pattern. No divide-by-zero occurs on valid
updates. A validity mode separates an all-ones legitimate value
from UINT64_MAX refusal. The C reference intentionally invokes the
original full matrix for every cell rather than reconstructing
one formula. The independent model uses Python wide integers with
explicit unsigned wrap.

Reproduce:
```sh
python3 -I -S -B tests/linux_lowmem_reserve_matrix_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Measured evidence](evidence/native-linux-lowmem-reserve-matrix-v1.json):
three complete source files, four new exact excerpts (including
the actual sysctl handler/table provenance and ratio initializer)
plus eleven inherited exact source excerpts and bound fixture.
The actual typed gate24 admitted one object, one ABI record and
zero relocations. 23,764 native calls matched 3,272 original
two-zone C, 20,450 original five-zone C and 42 adapter-only refusals.
Twenty-two actual read-only / inaccessible-page probes passed;
ten admitted compiled semantic mutants were detected and two
malformed graph cases left output canaries unchanged.
An independent real 16KiB protected host pthread ran every 23,764
case, verified 4KiB caller reserve and two actual guard faults.
Raw stack 3656 / conservative 15088 meets unchanged bound 16384,
with 1296-byte conservative margin. No actual kernel/IRQ deployment,
live pageset state or default provider switch is claimed.
