# Complete bounded copied-array closest-index candidate (LP64)

The original `find_closest` and `find_closest_descending` are ordinary
numeric scans over a supplied sorted array. This candidate never reads
an actual device configuration or driver state. Only copied ordinary
numeric arrays are provided; the return value is an index into that
supplied array, not a real device selection or action.

ABI `native_linux_sched_supplied_closest_index_lp64_v1(readbuf,i64,u64)
-> u64`. The read-only buffer contains 1 through 256 little-endian
four-byte integer elements. The query is a sign-extended i32. Mode
0/1 selects signed i32 ascending/descending; 2/3 unsigned u32
ascending/descending. The result is a bounded supplied-array index,
or adapter -22 as u64 on refusal. The candidate first validates shape,
query/mode, monotonic order, and every adjacent signed-i32 sum to be
within the original C-defined interval. This last guard is conservative
when the original loop would have exited before a later overflowing
sum; the candidate does not claim the rejected arrays are always
original UB. It reads no bytes beyond the supplied buffer or writes
to it.

For admitted LP64 inputs the original C operation ordering and types
are retained: signed midpoint division truncates toward zero;
unsigned 32-bit addition wraps before division; signed LP64 `long`
query/distance arithmetic preserves the original mixed-width behavior;
ties use the original strict right-distance comparison. The output
is not necessarily an ideal arbitrary-precision nearest element for
unsigned wrap: that difference is retained rather than normalized away.

This general scan is distinct from the existing PR #434 fixed tuple
provider `src/linux_closest_tuple_values_v1.hepta` (1/2/3/4-element
scalar exports, blob 0cd71852beaa65e834ace7c3aaa060b910e2a388). Its prior
public test replay at af53d3605721489d1d060f6ddb7c74095eb354d7,
`docs/evidence/native-linux-ordinary-closest-kunit-vectors-v1-20261224.json`
(blob c0542d926fb2be71c3127da03d205a1df227fe69), already exercised
the 5/8-element public arrays via host composition and fixed providers.
This candidate instead performs the entire bounded array scan in one
ordinary native HIA call for every public 5/8 and other array row.

The two whole original files are pinned. The full original ascending
and descending public numeric test functions run (5,204 assertions)
under actual LP64 host and ELF32 i386 QEMU on O0/O2/UB trap; all six
profiles pass. Their exact 5,204 expected rows are independently parsed
and each complete array is supplied directly to this native scanner.
The total 34,319 differential rows include that public domain, all
lengths 1..256, small sorted multisets, duplicates, ties and signed/
unsigned boundary inputs. Actual LP64 original C O0/O2/UB trap,
independent width-accurate model and two cold native builds match.
2,034 valid rows have an unsigned adjacent sum wrap and 522 rows
legitimately differ from ideal arbitrary-precision nearest-element
selection. These are deliberate original-C parity observations.
14 adapter guards and three compiled mutants detect the stated scope.
Two separate original signed-sum overflow processes terminate with
UB trap on actual 32/64-bit C rather than claiming a numerical value.

The general native wire profile is LP64. The original public
test corpus also passes i386 but this does not qualify the general
ILP32 arithmetic adapter, physical i386 HIA, or actual kernel KUnit
runner. No production/default route is changed.

```
python3 -B tests/test_linux_sched_supplied_closest_index_lp64_v1_native.py \
  --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
  --original PINNED_WHOLE_SOURCE_DIR --build NEW_BUILD
```
