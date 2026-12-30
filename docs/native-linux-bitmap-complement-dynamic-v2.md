# Native HIA dynamic bitmap complement, version 2

This component qualifies two little-endian, 64-bit-word bitmap interfaces against
the pinned original Linux implementation: complement into an independent
destination, and complement in place. It uses the original qualified HIA compiler,
link gate and complete export stack policy. A separate C reference preserves the
original inline `bitmap_complement` and generic `__bitmap_complement` definitions.
The native campaign observes complete allocations, actual argument words, actual
returns, retained state and the sealed code image before and after each call.

This is component qualification. It does not adopt these exports into the default
runtime, execute a guest kernel or close full Linux acceptance. Those fields remain
false or `HOLD` in the build, native and saved-replay receipts. Counts below describe
the frozen catalog and required checks; a particular execution is qualified only
when its actual build, native, protected-child and audited-replay reports pass.

## Two interfaces and one precise size rule

| Operation | HIA logical parameters | Physical HIA argument words | Original C bridge |
| --- | --- | --- | --- |
| `complement` | `source: readbuf`, `destination: mutbuf`, `raw_nbits: u64` | source pointer, source length, destination pointer, destination length, raw count | `oracle_bitmap_complement(dst, src, uint32_count)` returning `void` |
| `inplace` | `destination: mutbuf`, `raw_nbits: u64` | destination pointer, destination length, raw count | `oracle_bitmap_complement_inplace(dst, uint32_count)` returning `void` |

The exported HIA names are `native_linux_bitmap_complement64_v2` and
`native_linux_bitmap_complement_inplace64_v2`. They use respectively five and three
physical public words, within the unchanged original toolchain's six-word limit.
The build checks that limit before invoking a compiler. The C bridge for the first
operation reverses the HIA source/destination order explicitly.

The in-place C wrapper calls the original inline operation with `dst` as both
arguments. Its public C ABI still has only one pointer and one count. The harness
does not invent a second FFI pointer or report two equal observed pointer arguments.
The frozen reference helper binds the exact wrapper, and the source lock binds the
original dependencies. The FFI journal binds the actual two-argument call.

Both HIA operations normalize `raw_nbits` to its low unsigned 32 bits, then compute
the complete storage extent using promoted 64-bit arithmetic:

```text
required_bytes = 8 * ((uint32(raw_nbits) + 63) // 64)
```

The result ranges from zero to 536,870,912 bytes. The addition does not wrap at 32
bits. In particular, counts `0xffffffc1` through `0xffffffff` require 536,870,912
bytes; they do not become zero-byte operations. A zero normalized count is the only
zero-byte case. There is no capture-length or count policy cap in this version.

The HIA distinct-owner function checks the entire source and destination extent
before its first load or store. The in-place function checks the entire destination
extent and has no source-length argument. An insufficient active extent returns
the unsigned encoding of `-EINVAL` and changes no captured byte. Success returns
zero. The original C function has no such captured-length status: it is called only
when the complete active extents are admitted, and its actual return remains Python
`None` through `ctypes`, the journal and saved verification.

Every byte of every admitted complete word is inverted. Padding bits above the
logical bit count are inverted as well; there is no final-word mask. Bytes beyond
the complete-word extent, including captured tails and allocation canaries, remain
unchanged. In-place inversion reads the previous destination bytes and replaces
them with their complements. The independent saved C expectation is calculated
from the C allocation's own previous state, including its own retained history.

## Captures, real memory and C projection

Every allocated case retains two complete owners: root 0 is the destination and
root 1 is the source fixture. Their complete physical spans are disjoint, including
canaries and any protected-page mapping. The two C owners are also disjoint from
one another and from both HIA owners. Verification checks complete backing spans,
view offsets, logical extents, allocation generations and effective addresses.

For `inplace`, root 1 is a spectator. It is still allocated and compared byte for
byte before and after the call, but neither HIA nor C receives its pointer or length.
Changing the spectator's capture length cannot change in-place admission. This
distinguishes an actual one-owner operation from a transport that accidentally
passes or consults an unused source view.

HIA byte views may have any alignment. An actual original C `unsigned long *` view
must be eight-byte aligned. The C fixture therefore projects each complete owner
with at most seven additional bytes and records the projection, the whole owner,
and its precise effective view. It never calls C with an unaligned typed pointer.
For in-place C, only the active destination view is an argument. The separate
spectator allocation remains observable but unused.

Protected cases run in a separately captured child process. HIA read-only source
mappings are read-only; destination mappings are writable. Each logical HIA root
ends at a guard boundary according to the shared qualified allocation primitive.
C alignment padding can leave up to seven bytes between a logical root and its
guard. The saved verifier counts actual required-end guard contacts separately for
destination and source, and reports calls for which every active required end
touches a guard. It does not describe padded C cases as exact-end guards. For
in-place calls the active-role set contains only the destination.

Raw controls use actual null pointer words with synthetic full-width length and
count metadata. They are restricted to provable extent refusals or normalized-zero
no-access calls. They never enter original C. No large backing allocation is
claimed for a synthetic maximum-length argument. The catalog's four successful
1 MiB cases are separate real resident allocations with their complete eight-byte
tails observed on both HIA and C sides. This campaign does not allocate or execute
the full 512 MiB maximum extent.

## Frozen plans and retained history

The current catalog plans 7,367 HIA calls and 6,174 original C calls. The native
receipts derive and verify actual counts from their journals.

| Part | HIA cases | Planned C calls | Purpose |
| --- | ---: | ---: | --- |
| Ordinary isolated cases | 6,348 | Included in ordinary-part total below | Low counts, complete-word boundaries, bytes, phases, extents and full-width carriers |
| Retained sequence | 14 | Included in ordinary-part total below | Persistent allocation identity and caller updates |
| Incorrect compiled subjects | 8 | Included in ordinary-part total below | Actual safe witnesses against unchanged original C where admitted |
| Ordinary part total | 6,370 | 6,133 | Correct, retained and incorrect subjects |
| Protected allocated cases | 206 | 41 | Real read-only/writable mappings, exact and short active extents |
| Raw metadata cases | 791 | 0 | Null no-access boundary and full-width argument transport |
| Complete campaign | 7,367 | 6,174 | Both parts and all actual returns |

The ordinary catalog includes all 256 byte values at seven selected counts for
both operations, low counts through word boundaries, each source/destination view
phase, high bits in the raw count, inactive-source lengths, older policy limits and
four resident 1 MiB cases. The final 63 unsigned counts appear as extent refusals;
their synthetic metadata does not substitute for resident maximum-size execution.

The retained sequence has fourteen calls, thirteen transitions and five explicit
caller byte assignments across the two owners. It alternates distinct-owner and
in-place operations, includes two successive in-place complements, partial extents,
refusals, normalized zero and high-bit count carriers. Every transition preserves
the previous complete after-image, applies the declared caller updates, and checks
the next complete before-image. C's destination history is reconstructed
independently, including skipped-call snapshots. Address and allocation-generation
continuity are checked for both sides.

## Original C provenance

`tests/linux_bitmap_complement_dynamic_v2_reference.py` stages the dedicated locked
original inputs and compiles a no-libc shared reference twice. The source lock binds
24 complete original files and ten exact selected regions containing the two
original function definitions and their dependencies. The selected original regions
are copied without rewriting. The bridge records the explicit LP64 little-endian
profile and checks the promoted `BITS_TO_LONGS` width and maximum-count arithmetic.

Both compilation commands, their controlled environment, tool identities, actual
dependency lists, full ELF files, exports and executable text are retained. The two
compilations must be byte-identical, expose exactly the declared two wrappers, and
have no unresolved symbols or `DT_NEEDED` dependencies. Preliminary reference
qualification and the fresh pair built inside a final native campaign remain
separate evidence. The helper's saved verifier is file-only.

The native loader uses immutable sealed memfd images and rechecks the complete file
and text identity at every boundary. Original C and HIA libraries are kept open
through each native part. The ordinary part admits the correct subject and eight
declared incorrect subjects; the protected child loads only the correct subject.

## Actual incorrect subjects and saved-observation controls

Nine HIA modules are compiled: one correct source and eight declared variants. Each
module receives two original subject compiler invocations and an original compiled
prelink-gate invocation. A successful full build therefore records 27 attempted
compiler processes, 27 completed compiler processes, nine gate calls and eighteen
complete exported stack proofs. The attempt journal is distinct from the completed
module count, so a failing compiler attempt is not silently counted as zero.

| Incorrect variant | Safe witness purpose |
| --- | --- |
| `legacy-capture-cap` | An older capture-size policy must not reject an otherwise empty call |
| `legacy-count-cap` | A complete extent above the older count cap must be admitted |
| `size-wrap32` | Maximum unsigned count must not wrap the complete extent to zero |
| `byte-rounding` | One logical bit still uses a complete eight-byte word |
| `skips-last-byte` | The final byte of the complete extent must be inverted |
| `copy-not-complement` | Source bytes must be inverted rather than copied |
| `inplace-clears` | In-place bytes must be inverted from their previous values |
| `returns-one` | Successful status must be zero even when the stores are correct |

These are real compiled and executed wrong subjects with safe nontrapping
witnesses. Their expected HIA observations use the declared incorrect model. Their
C comparison always uses the unmodified correct model and original C library.

Saved verification separately requires 38 ordinary and eleven raw corruption
controls to fail. Those controls modify copies of saved observations only. They
cover status and true `void`, destination/source/spectator bytes, padding and tails,
canaries, aligned C pointers, full-width counts, argument order and arity, metadata
refusal, cross-side allocation overlap, sealed text, retained state and actual FFI
events. In-place controls explicitly reject a fabricated extra source argument, a
changed previous destination byte, and a changed destination pointer at the event
boundary. These controls do not execute their corrupted pointer values or introduce
additional wrong native subjects.

## Audited saved replay

Saved replay validates the exact frozen source closure, source snapshots, runtime,
compiler and gate identities, every complete graph, each sealed-library binding,
the two native parts, the protected process, all argument/return events and complete
backing images. Part paths must be the campaign's own ordinary and protected report
paths and must bind the same exact build and original-C reports.

The unchanged qualified replay audit surrounds this verification. It denies subject
library loads and native entry first at their boundaries, and rejects new execution
other than the exact original static decoder invocation over a bound immutable
library. It allows exactly 27 decoder subprocesses: nine modules verified in each
of the campaign and two parts. It requires a completed inactive audit scope and zero
rejected attempts. No HIA compiler, C compiler, library load, HIA entry, original-C
entry or guest is permitted during the replay. Decoder attempts and their bound
files are retained rather than inferred from a declared zero-call counter.

Complete before/after images establish the observed state effects. They do not
establish every internal load/store ordering or speculation property. Guard pages,
the qualified source and complete graph checks add their explicit bounded evidence;
the report keeps `native_access_order_equivalence_claimed` false.

## Reproduction and CI

From the repository root, restore the qualified ordinary tools with
`tools/run_ext2_dir_fd_stat_enumeration_v1_ci.py --restore-tools`. Use a fresh output
directory for each stage:

```bash
python3 -I -S -B tests/test_linux_bitmap_complement_dynamic_v2_native.py --build \
  --core-compiler /path/to/tools/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/tools/qualified-tools/disjoint \
  --output /fresh/complement-build
python3 -I -S -B tests/test_linux_bitmap_complement_dynamic_v2_native.py \
  --run /fresh/complement-build/report.json --output /fresh/complement-native
python3 -I -S -B tests/test_linux_bitmap_complement_dynamic_v2_native.py \
  --replay /fresh/complement-native/report.json --output /fresh/complement-replay
```

The dedicated workflow runs source and independent model/provenance checks,
restores the original tools, compiles every module, executes both native parts and
performs audited saved replay. Its push and pull-request filters are the same exact
sorted `source_paths()` file closure plus the original compiler-capsule directory.
The harness checks equality with both filter lists. Unrelated component, coverage
or top-level README changes therefore do not trigger this campaign. The workflow
retains all success or failure artifacts and does not cancel an earlier run.

A retained capsule preserves complete source snapshots, compiler/gate/ELF records,
raw native images and events, protected child output, replay audit, preliminary
checks and actual process outcomes. Its manifest binds every member's bytes and
mode. External source and compiler paths remain part of the original verifier
contract. Such retention is not described as a tested fresh-location portable
restoration package unless a separate exact restoration has actually passed.
