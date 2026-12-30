# Native Linux bitmap region ownership

This additive component implements the pinned Linux bitmap helpers for finding,
allocating and releasing power-of-two regions. The public HIA entries are
`native_linux_bitmap_find_free_region64_v1`,
`native_linux_bitmap_allocate_region64_v1` and
`native_linux_bitmap_release_region64_v1`. The module retains the complete
qualified bitmap-set and bitmap-clear providers and adds the bounded coordinator
and occupancy probe.

The native driver builds the correct module and seven declared incorrect modules
with the original HIA tools. It compares real complete-state observations with
unchanged original C functions, checks protected boundaries and retained
allocation lifetimes, and audits a separate saved replay. This document defines
the campaign; terminal results belong in the validation receipt. Model/source
checks alone do not establish native qualification. Default adoption remains
false and full Linux acceptance remains `HOLD`.

## ABI and bounded admission

All three HIA exports have parameter kinds `[7, 1, 1]`, effects 14 and an unsigned
64-bit result. Each carries four physical ABI words:

| Word | Meaning |
| --- | --- |
| 0 | Mutable bitmap pointer |
| 1 | Captured bitmap extent, full unsigned 64-bit word |
| 2 | Raw bits/position argument, full unsigned 64-bit word |
| 3 | Raw order argument, full unsigned 64-bit word |

For `find_free`, the first scalar is the bit count to search. For `allocate` and
`release`, it is the specified starting bit position. Both scalar carriers
independently narrow to their unsigned low 32 bits. The normalized bits/position
must be at most 32,768, and order must be in **0 through 31**. Region size is
`span = 1 << order`, which is nonzero in the original unsigned-int domain for
that admitted order range.

The captured extent is at most 4,096 bytes. Before any bitmap load or store, the
adapter validates the entire relevant rounded word extent:

| Operation | Accessed end | Required captured bytes |
| --- | --- | --- |
| `find_free` | `floor(bits / span) * span` | `8 * ceil(accessed_end / 64)` |
| `allocate` | `pos + span` | `8 * ceil(accessed_end / 64)` |
| `release` | `pos + span` | `8 * ceil(accessed_end / 64)` |

The accessed end must be at most 32,768. Metadata refusals return the unsigned
representation of `-EINVAL` and leave every byte unchanged. Complete-word
admission is required even though HIA's occupancy helper reads individual bits;
the original C helpers may load complete unsigned-long words.

Finding a region requires only the prefix containing complete candidates. For
example, 65 bits and order 6 have one 64-bit candidate and need only eight bytes.
The bit at position 64 is outside every complete candidate. If `bits < span`,
the accessed end is zero, no bitmap access occurs, and the result is `-ENOMEM`.
This includes admitted `find_free` orders 16 through 31 and a zero-byte capture.
Orders 32 and above are refused. `allocate` and `release` with orders 16 through
31 exceed the bounded accessed end and are refused.

## Operation semantics and returns

The pinned original functions are the inline region helpers in
`include/linux/bitmap.h`, selected by
`compatibility/native-linux-bitmap-region-v1-linux-source-lock.json` at Linux
commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The original `allocate` helper
uses `find_next_bit` and `bitmap_set`; `release` uses `bitmap_clear`. The HIA
coordinator is checked against those original definitions.

`find_free` visits candidate starts `0, span, 2 * span, ...`, stopping before a
partial final candidate. It commits the first wholly free candidate and returns
its bit position. A successful search allocates the region immediately. If all
complete candidates are occupied, it returns `-ENOMEM` with no writes.

`allocate` tests the specified contiguous interval. Any occupied bit causes
`-EBUSY`, without changing a byte. If the interval is wholly free, it sets every
bit and returns zero. `release` clears the specified interval and preserves all
other bits. **Specified positions need not be aligned to span**; only the
candidate sequence of `find_free` has that alignment rule. Exclusive ownership
or external synchronization is required. Atomic/concurrent use is outside this
component qualification.

| Outcome | HIA unsigned 64-bit result |
| --- | --- |
| Found and allocated | First candidate's bit position |
| Specified allocation/release success | `0` |
| Metadata refusal, `-EINVAL` | `18446744073709551594` |
| Specified interval busy, `-EBUSY` | `18446744073709551600` |
| No complete free candidate, `-ENOMEM` | `18446744073709551604` |

The original C find/allocate functions return signed int32. Their actual result
is read through `ctypes.c_int32` and sign-extended to the HIA unsigned 64-bit
representation for comparison. The original C release function returns **void**:
its real FFI result is `None`, and its full bitmap state is compared separately.
The driver never fabricates a numeric C release status. HIA release returns zero
on an admitted call.

## Original C build and physical transport

`tests/linux_bitmap_region_v1_reference.py` retains 26 complete original files,
70 unchanged selected regions totaling 16,078 bytes and 13 original functions.
It fixes a GNU little-endian LP64 profile with 64-bit unsigned long, 32-bit
unsigned argument and 32-bit signed order. The original Makefile binds selected
aliasing/overflow flags. Its three ABI-only wrappers have a common argument
shape:

```c
int  oracle_bitmap_find_free_region(unsigned long *, unsigned int bits, int order);
int  oracle_bitmap_allocate_region(unsigned long *, unsigned int pos, int order);
void oracle_bitmap_release_region(unsigned long *, unsigned int pos, int order);
```

The helper performs two fresh C compilations, requires identical complete shared
objects, checks both actual dependency sets, exactly three exports, no undefined
imports and no `DT_NEEDED` dependency. It records exact original regions,
controlled command environment, compiler/linker identities and full ELF/text
metadata. A preliminary reference build is retained separately; the native
campaign builds its own fresh pair.

Each allocated HIA case owns one complete bitmap backing allocation. C receives
an independent owner containing the same logical bytes. Up to seven checked
padding bytes align the effective C bitmap pointer to eight bytes while keeping
the logical view offset. Unaligned HIA pointer cases are labeled
`aligned-c-projection`; aligned HIA pointers use
`equally-aligned-disjoint-copy`. This pointer alignment is separate from the
bit-position alignment of a requested region.

C runs for every bounded admitted allocated case, including busy/no-space
results and an empty search. On an allocated metadata refusal, the driver keeps
real safe C arguments and complete unchanged C owners, with `called=false`,
`value=null` and no C events. Raw cases have no C allocation or fabricated C
record. HIA and C complete owners must be disjoint, and every observed byte,
logical offset, padding byte and canary must match its expected state.

## Native catalog, protection and retained state

The frozen catalog exercises all 256 byte values with several orders for each
operation, word/bit/range boundaries, all major order limits, both scalar high
carriers, capture caps, nonzero view offsets, specified unaligned positions and
first-candidate search alignment. It includes exact scanned-prefix captures
smaller than the nominal bit count's complete-word extent. Counts are derived
from the catalog and verified against the actual record stream; planned counts
are not reported as completed native calls.

The protected plan runs in a separate process with writable bitmap mappings and
real inaccessible pages before and after each owner. The driver preserves the
child's command, exit status, stdout and stderr. Every complete accessible
mapping is retained. Physical span checks include both guard pages. For C, the
verifier derives whether the logical end meets the guard or precedes it because
of alignment padding; it does not label a padded logical end as immediately
protected.

Raw controls pass a NULL bitmap pointer with full-width length and scalar words.
An independent transport check permits only a metadata refusal or admitted
`find_free` with zero accessed end. An admitted raw empty search returns
`-ENOMEM`; a raw refusal returns `-EINVAL`. A raw call that could probe, set or
clear bitmap memory is rejected before target entry. These large declared
extents are metadata cases, not resident arrays of that size. C is skipped for
all raw cases.

Twelve retained calls reuse the same HIA owner and the same C owner through
allocation, repeated search, busy allocation, release and reallocation. Two
explicit caller byte assignments alter the bitmap between calls. The verifier
requires exact previous-after → caller-update → next-before continuity, physical
address and allocation-generation identity, complete padding/canaries and
independently retained C state. The sequence includes specified unaligned
release/reallocation, a whole-region release, high scalar carriers and a final
empty search.

Every real entry has separate attempt and return events containing its exact
export name, physical arguments and actual return value, including C `None`.
The full sealed library file and executable text are checked before and after
every call. Correct outcomes come from the independent whole-integer model;
original C and HIA are each compared to complete expected owners. The model's
candidate counter is a semantic prediction, not an instruction-level native
trace. Native access-order equivalence is not claimed.

## Incorrect modules and saved corruption controls

Seven separately compiled incorrect modules retain complete providers and have
safe, distinguishing witnesses:

| Module | Deliberate error |
| --- | --- |
| `find-does-not-allocate` | Returns a free position without allocating its bits |
| `find-ignores-alignment` | Advances by one bit rather than by span |
| `allocate-ignores-busy` | Writes and reports success for an occupied interval |
| `release-clears-from-zero` | Clears the wrong starting position |
| `raw-argument` | Fails to normalize the bits/position carrier |
| `raw-order` | Fails to normalize the order carrier |
| `no-space-as-busy` | Returns `-EBUSY` instead of `-ENOMEM` |

Each actual incorrect outcome must match its separately modeled mistake and
must differ from the correct return/state. These observations are kept distinct
from correct-subject successes.

The saved verifier also changes recorded returns, void-result representation,
complete bitmap state, missing search/release writes, busy/no-space preservation,
exact prefix admission, unchanged tails/canaries, C alignment, normalized and
full-width arguments, skipped/real call status, physical owner overlap, sealed
text and retained transitions. It checks export-name, void-return and full-word
argument event corruption as separate journal controls. There are 31 ordinary
controls and six raw controls in the defined plan. These file-only controls make
no target calls and are separate from the seven actual incorrect modules.

## Original build and audited replay

The build uses the unchanged ordinary HIA toolchain and native prelink gate.
Each of eight modules receives two subject compilations and one gate
compilation, giving 24 original HIA compiler processes and eight actual gate
calls. Every module retains all three public exports. The complete linked-graph
stack proof covers all **24 module/export combinations** under the existing
65,536-byte policy. No source-size estimate or reduced export graph substitutes
for those proofs.

The driver supports `--build`, `--run`, its internal `--protected` child mode,
and `--replay`. The final native campaign loads each correct/incorrect HIA
library through the unchanged sealed loader, builds its own fresh original C
pair and preserves all raw observations and process evidence.

Saved replay checks exact source snapshots and modes, complete build/tool
identities, linked metadata, original C provenance, journals and campaign-local
paths. Both native parts must bind the same build and reference reports as their
parent. Each record is checked for its expected operation/export, full physical
arguments, signed-int or void return, expected owner bytes, FFI events, memory
identity and library identity.

The unchanged `ReplayAudit` permits only the original static decoder on complete
immutable HIA text. Compilation, target loading and native entry are prohibited;
the sealed-loader and invocation boundaries have explicit first-entry guards.
The top-level build verification and two part verifications give exactly **24
static decoder attempts**, three for each of eight module images. Three exports
per image do not create additional decoder processes. A passing replay has zero
rejected attempts, a completed inactive audit scope, and zero new HIA/C target
calls, compilers, target library loads or guests. The full audit journal is kept.

## CI, reproduction and evidence

The dedicated workflow is `.github/workflows/native-linux-bitmap-region-v1.yml`.
Its push and pull-request path lists enumerate the driver's complete source
closure, including the workflow itself, plus the original compiler-capsule
directory. The driver checks that both lists exactly equal that canonical set.
No broad source/test/tool directory filter is used. Adding a dependency requires
updating both lists, and unrelated ledger/README/component files remain outside
the declared path set. The full test matrix is preserved.

The workflow checks the author, independent model tests and original-reference
provenance tests, restores the pinned ordinary tools, runs all three phases and
retains complete outputs on success or failure. It records both stdout and
stderr for each logged command. Use new directories for local execution:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_region_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_region_v1_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_region_v1_reference.py
/usr/bin/python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output /absolute/fresh-tools
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_region_v1_native.py --build \
  --core-compiler /absolute/fresh-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/fresh-tools/qualified-tools/disjoint \
  --output /absolute/fresh-region-build
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_region_v1_native.py \
  --run /absolute/fresh-region-build/report.json --output /absolute/fresh-region-native
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_region_v1_native.py \
  --replay /absolute/fresh-region-native/report.json --output /absolute/fresh-region-replay
```

The durable evidence must retain original source/tool snapshots, full HIA and C
builds, wrong sources, all before/after owners and events, protected child files,
execution/audit receipts, exact commands and output, and separately labeled
preflights. Failed attempts remain intact; changed inputs require a fresh bound
build. Preserve modes and reopen every archive member for byte-for-byte
readback. Retain the public compiler capsule and restored-tool receipt. This is
complete retained evidence, not a self-contained or fresh-location-restored
package while external runtime and GNU tool paths remain dependencies.
