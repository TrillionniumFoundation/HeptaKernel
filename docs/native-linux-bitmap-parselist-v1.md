# Bounded native Linux bitmap list parsing

This component implements the pinned Linux `bitmap_parselist` grammar for two
disjoint captured views. Its public entry is
`native_linux_bitmap_parselist64_v1(text: readbuf, bitmap: mutbuf, nmaskbits: u64)`.
The source retains the complete qualified bitmap-zero and bitmap-set providers.
The qualification driver builds the correct module and seven deliberately
incorrect modules with the original HIA toolchain, compares complete native
observations with the unchanged original C functions, and audits a separate saved
replay. Component evidence does not promote the default runtime or close full
Linux acceptance; those states remain `false` and `HOLD`.

This document specifies the campaign. Actual completed build, call, stack and
replay results belong in the separately retained validation receipt. Source
checks or model tests alone are not native qualification.

## Entry and admission

The ABI manifest is
`compatibility/native-linux-bitmap-parselist-v1-abi.json`. Its sole export has HIA
parameter kinds `[6, 7, 1]`, effects `14`, and an unsigned 64-bit result. The native
bridge transports five register words in this order:

| Word | Meaning |
| --- | --- |
| 0 | Captured text pointer |
| 1 | Captured text extent, as the full unsigned 64-bit word |
| 2 | Mutable bitmap pointer |
| 3 | Mutable bitmap extent, as the full unsigned 64-bit word |
| 4 | Raw `nmaskbits` carrier, as the full unsigned 64-bit word |

Both extents must be at most 4,096 bytes. Only the low 32 bits of `nmaskbits` are
used; that normalized count must be at most 32,768. The destination must contain
all `8 * ceil(bits / 64)` bytes of the original little-endian 64-bit bitmap words.
Before the first store, the implementation also searches within the captured
text view for its first NUL. An absent captured NUL refuses the call even if a
newline appears in the view. The original C API accepts newline-terminated
strings in some paths; this component deliberately requires a captured NUL so
all accepted parsing reads have a retained allocation bound.

Admission refusals return the unsigned representation of `-EINVAL`, with every
source and destination byte unchanged. Once admitted, the function clears the
complete required bitmap words before parsing, including for an empty string.
It then applies regions in order. A later syntax, range or decimal overflow error
keeps that initial clearing and every earlier committed region. Bytes outside
the required complete words remain unchanged, including destination view tails
and bytes elsewhere in the enclosing owner.

| Result | HIA representation |
| --- | --- |
| Success | `0` |
| `-EINVAL` | `18446744073709551594` |
| `-ERANGE` | `18446744073709551582` |
| `-EOVERFLOW` | `18446744073709551541` |

The captured source is read-only. Source and destination owners are disjoint;
this component has no in-place or shared-owner alias mode. Empty captured text
is a refusal, including when `bits == 0`. A real captured NUL with `bits == 0`
can be admitted and need no bitmap stores, but its grammar still determines the
return value.

## Original parsing order

The source lock
`compatibility/native-linux-bitmap-parselist-v1-linux-source-lock.json` identifies
Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The retained original
`lib/bitmap-str.c`, including the region helpers and `bitmap_parselist`, is under
`tests/linux_reference/string_token_v1_locked/`. Its original ctype and numeric
parsing dependencies are also retained and locked. The C helper selects exact
original regions; it does not replace the parser with the Python model.

The grammar includes decimal indices, inclusive ranges, uppercase `N` for the
last bit, case-insensitive `all`, and grouped ranges such as `0-7:1/2`. Linux's
original whitespace classification includes byte `0xA0`; commas are additional
region separators. All 256 byte values are exercised at seven grammar positions.

Several order-dependent behaviors are explicitly retained:

- The region finder skips leading whitespace, including newlines. `\n1` can
  therefore set bit 1.
- An ungrouped region ending at a newline returns the original null continuation
  and terminates. With sufficient bitmap size, `0-0\n1` sets only bit 0.
- A grouped region returns the position immediately after its group number.
  The next region finder can skip the newline and continue. `0-0:1/1\n1` sets
  both bits 0 and 1.
- Grouped regions do not require a trailing separator before committing. In
  `0-7:1/2x`, the even bits are set before the next parse reports `-EINVAL`.
  In `0-7:1/2N`, the following `N` can be parsed as another region.
- Region format checks precede the ending-bit range check. With zero bits,
  `all` and `N` produce a zero group width through unsigned 32-bit wrap and
  return `-EINVAL`; numeric `0` instead reaches `-ERANGE`.
- Group advancement is modulo `2^32`. For example,
  `64-64:1/4294967295` visits 64, 63, ..., 0 before leaving the bounded range.
  The implementation preserves this descending walk and the zero-length-store
  case when the selected group offset is zero.
- Decimal values above `4294967295` return `-EOVERFLOW`. The HIA helper can stop
  its scan as soon as that bound is exceeded; the original C helper may scan more
  digits before reporting its overflow flag. Final return and complete state are
  compared. Native access-order equivalence is not claimed.

The model's group/region counters describe its derived semantic walk. They are
not instrumentation of the native HIA or original C instruction stream.

## Original C reference and transport

`tests/linux_bitmap_parselist_v1_reference.py` builds two fresh copies of a
no-libc shared object and verifies their complete byte identity. Its single
ABI-only wrapper is:

```c
int oracle_bitmap_parselist(const char *text, unsigned long *bitmap,
                           int nmaskbits);
```

The reference fixes a little-endian GNU LP64 profile: 64-bit unsigned long and
pointers, 32-bit signed int, the unchanged generic implementations, and the
original selected macro/type regions. It records exact source regions, tool
identities, command environment, actual dependency sets, both complete ELF files
and export/dependency checks. Preliminary C-only validation is retained
separately; the final native campaign builds its own fresh pair.

The ctypes prototype uses `c_int32` for the result and the normalized third
argument. Negative results are read as signed 32-bit values and then extended to
the HIA unsigned 64-bit representation for comparison. Reading a negative C
result directly through an unsigned 64-bit prototype would leave the upper
register bits unspecified and is not used.

Original C text needs only byte alignment. This parser does not form a pointer
before its starting text, so the driver does not add a fabricated preceding
text byte. The bitmap pointer must be 8-byte aligned. For C, the driver retains a
separate copy of each complete owner and inserts up to seven bytes of checked
alignment padding around the bitmap owner. It keeps view offsets relative to
that owner. A call whose HIA bitmap address is unaligned is labeled
`aligned-c-projection`; an aligned HIA address uses
`equally-aligned-disjoint-copy`. Alignment padding and all complete owner bytes
are observed before and after each call.

C is invoked for every admitted case, including syntax, range and overflow
errors with initial clearing or partial region writes. It is skipped for HIA
metadata and captured-NUL refusals. Skipped allocated C cases still retain their
real safe pointer arguments and full before/after roots, but have `called=false`,
`value=null`, and no FFI attempt/return events. Raw both-null cases have no C
transport or fabricated C observation.

## Native campaign and protected boundaries

`tests/test_linux_bitmap_parselist_v1_native.py` owns four explicit modes:
`--build`, `--run`, `--protected` for its child process, and `--replay`.
The ordinary plan includes grammar, all-byte classification, full-width scalar
carriers, complete-word boundaries, view offsets, capture caps, retained state
and one safe witness per incorrect module. Counts are derived from the frozen
catalog and checked again against every actual record.

Every allocated call records both entire accessible owners, actual pointers and
extents, allocation generation, all prefix/suffix canaries and C alignment
padding. The verifier requires separate complete owners on each side and
between HIA and C. Protected-owner span checks include the inaccessible leading
and trailing guard pages. It also binds the complete loaded library file, seals
and executable text before and after every call.

The protected plan runs in a separate process. Captured text mappings are
read-only, bitmap mappings are writable, and each physical owner ends at a real
inaccessible page. The report preserves the child's exact command, exit status,
stdout and stderr. A logical C bitmap end can precede its physical guard because
of alignment padding; the reader derives and reports the exact logical-end
geometry. It does not claim an immediate logical guard where padding intervenes.
No prefix is added to C text, so an exact source end remains directly guarded.

Raw controls pass both pointers as NULL with full-width metadata. They are
limited to an independently checked metadata refusal or a zero-length text
capture, which cannot contain a NUL. Consequently no raw call may dereference
either pointer or clear bitmap storage. Raw NULL with a nonzero metadata-admitted
text extent is rejected by the driver before entry. Large declared raw extents
are metadata tests, not resident allocations of that size.

Ten retained calls keep the same two HIA owners and the same two C owners across
the sequence. Explicit caller byte updates modify the source. Replay checks
every transition from the previous after-image through those exact updates to
the next before-image, including allocation addresses, padding and independently
retained C state across a skipped call. New owners cannot substitute for this
sequence while merely reusing the expected bytes.

## Incorrect subjects and saved-record controls

The seven intentionally incorrect HIA modules preserve the complete source
structure and providers while changing one declared semantic decision:

| Module | Distinguishing behavior |
| --- | --- |
| `skips-initial-zero` | Leaves old bitmap bits before setting the new region |
| `no-u32-group-wrap` | Advances group indices without the required 32-bit wrap |
| `leading-newline-stops` | Ends at leading newline instead of skipping it |
| `requires-group-delimiter` | Rejects a grouped suffix before committing its region |
| `raw-bits` | Uses the entire scalar instead of low 32 bits |
| `format-error-as-range` | Reports `-ERANGE` for the earlier region format error |
| `accepts-2pow32` | Accepts and truncates the first decimal value outside uint32 |

These are actual separately compiled modules, with safe nontrapping witnesses
and independently calculated incorrect return/state. Their observations must
match those incorrect outcomes and differ from the correct outcome. They are
not counted as correct-subject successes.

Separate saved-record corruption controls change observed bytes, statuses,
signed-result widening, raw and normalized argument words, C alignment,
capture refusal, prior region commits, newline behavior, wrapped low bits,
physical owner relationships, sealed text and retained transitions. Each change
must be rejected by the file-based verifier. These controls do not call any
target function and are distinct from the seven compiled wrong modules.

## Original toolchain and audited saved replay

The build uses the existing `hia_primitives_native` boundary and the unchanged
qualified sealed loader and replay-audit helpers. Each of eight modules receives
two original subject compilations and one original prelink-gate compilation.
Each native gate is actually called. Every exported entry is covered by the
complete linked-graph static stack policy; no source-size estimate substitutes
for that proof. The required build totals are 24 HIA compiler processes, eight
native gates and eight single-export stack results. Target entry calls do not
occur during this build phase.

Saved replay first verifies exact source snapshots, modes, all graph/tool inputs,
ELF metadata, complete journals, original C provenance and campaign-local paths.
Each part must bind the same build and C-reference reports as its parent.
It reconstructs every expected complete root from the frozen catalog, then
checks the real full-width arguments, FFI attempt/return sequence, native result,
library binding, retained ownership and independent C result/state.

The unchanged `ReplayAudit` permits only the original static decoder over each
complete immutable HIA text image. It rejects compilation, library loading and
subject/native entry. The top-level verification plus two part verifications
produce exactly 24 decoder subprocess attempts: three for each of eight modules.
A passing replay has zero rejections, a completed inactive audit scope, and zero
new HIA calls, C calls, compiler invocations, library loads or guests. Its complete
audit journal is retained. Subject invocation and sealed-loader boundaries have
explicit first-entry audit guards.

## Running and retaining evidence

The dedicated GitHub workflow is
`.github/workflows/native-linux-bitmap-parselist-v1.yml`. It checks the author,
model and C provenance tests, restores the original compiler capsule, executes
all three phases and uploads the complete work directory on success or failure.
The default kernel route is unchanged.

Both push and pull-request filters enumerate the driver's complete source
dependency closure, including the workflow itself, plus the original compiler
capsule directory. The driver verifies both exact path lists whenever it checks
the source closure. It does not use broad `src/**`, `tools/**`, `tests/**` or
`compatibility/**` filters. Unrelated ledger, README and component changes are
therefore outside this workflow's declared path set; the full test plan is
unchanged. If a dependency is added, the two path lists must be updated together
with that source change. Earlier preflights made before this filter revision are
retained as historical static/transport evidence; the native build binds the
final preflight and final source bytes.

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_parselist_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parselist_v1_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parselist_v1_reference.py
/usr/bin/python3 -I -S -B tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py \
  --restore-tools --output /absolute/fresh-tools
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parselist_v1_native.py --build \
  --core-compiler /absolute/fresh-tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/fresh-tools/qualified-tools/disjoint \
  --output /absolute/fresh-list-build
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parselist_v1_native.py \
  --run /absolute/fresh-list-build/report.json --output /absolute/fresh-list-native
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parselist_v1_native.py \
  --replay /absolute/fresh-list-native/report.json --output /absolute/fresh-list-replay
```

Use new output directories for each attempt. Keep failed attempts and their
actual process exits; a corrected input needs a newly bound build. The durable
evidence should include all source snapshots, original tool restoration receipt,
public capsule and restored tools, complete HIA and C build outputs, raw native
observations, protected child files, audit records, exact invocation captures
and separately labeled preflights. Preserve modes and verify every archive
member after packing. This is complete retained evidence; external Python and
GNU tool paths remain bound, so it is not described as a self-contained or
fresh-location-restored package without a separate successful restoration.
