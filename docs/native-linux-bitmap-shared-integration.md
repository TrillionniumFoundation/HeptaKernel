# Native bitmap rank and replacement in the shared runner

`bitmap_pos_to_ord` and `bitmap_replace` are registered in the ordinary native
runner alongside the existing 27 components. Their original HIA sources, ABIs,
adapters, reference functions and frozen source controls are unchanged. Each
new component uses all eight byte offsets. The production change is four
insertions in `tests/linux_time64_native.py`: component registration, corpus
routing, author-input collection and alignment selection.

The integration retains all 36 existing machine and observation functions and
the guarded-root class byte for byte. The original 27 component routes and
their alignment choices are preserved. Both new entries use the original Core
admission gate, pinned disjoint compiler, static linker, stack checks, sealed
library loading and complete-root observer.

## Actual native qualification on 2026-12-25

Both components completed two identical native compilations, one original Core
admission gate invocation, one sealed subject-library load and their entire
ordinary HOST corpus. A separate SAVED pass rechecked every recorded call
under the existing no-execution barrier.

| Measurement | `bitmap_pos_to_ord` | `bitmap_replace` |
| --- | ---: | ---: |
| Public exports | 2 | 2 |
| Frozen build inputs | 135 | 125 |
| Native machine text bytes | 15,134 | 18,353 |
| Maximum standalone stack bytes | 16,864 | 22,240 |
| Unchanged stack capacity | 65,536 | 65,536 |
| Ordered corpus rows | 5,316 | 3,328 |
| Alignment offsets | 0–7 | 0–7 |
| Actual native calls | 42,528 | 26,624 |
| Complete allocation/guard bytes counted once | 11,598,528 | 4,582,880 |
| SAVED call records rechecked | 42,528 | 26,624 |
| New native calls during SAVED | 0 | 0 |

Every return, scalar carrier, complete captured root and both guards are
checked. Rank retains the distinct full-width `-1` and `-22` results and counts
only set positions strictly before the target. Replacement retains packed
offsets and word-by-word overlap behavior; it does not substitute a whole-input
snapshot for the original mutation order.

These are host-native component results. They do not establish guest execution,
default kernel routing, arbitrary Linux bitmap bounds, process ownership,
concurrency or full Linux compatibility. The runner retains
`default_runtime_integrated=false`, `syscall_complete=false` and full Linux
acceptance `HOLD`.

## Reproduce the complete machine campaign

Use the original restore target to materialize the pinned tools, or supply
already verified Core and disjoint compiler paths:

```sh
make -f tools/linux_time64_native.mk restore-linux-time64-native-tools TIME64_NATIVE_WORK=/absolute/fresh/work
make -f tools/linux_time64_native.mk qualify-linux-bitmap-native TIME64_NATIVE_WORK=/absolute/fresh/work
```

With already restored tools:

```sh
make -f tools/linux_time64_native.mk qualify-linux-bitmap-native \
  TIME64_NATIVE_WORK=/absolute/fresh/work \
  TIME64_NATIVE_CORE_COMPILER=/absolute/tools/core/native-compiler-rebuilt-2 \
  TIME64_NATIVE_DISJOINT_DIR=/absolute/tools/disjoint
```

The aggregate target first runs the eight integration controls, then runs
BUILD, HOST and SAVED in order for each component. Each stage requires its own
fresh output directory and preserves failures. Generic existing targets also
accept `TIME64_NATIVE_COMPONENT=bitmap_pos_to_ord` or `bitmap_replace`.

## Existing controls and source history

`tests/test_linux_bitmap_native_integration.py` checks the live 29-component
registry, old routes, complete unchanged machine functions, full ordered corpus
counts, original author-input closures, all alignment offsets and strict
observation rejection. The new source-inverse fixture is 11,989 bytes; it records
only the added text and the narrow historical-control edits.

The older static suite contains exact shared27 file identities and historical
whole-file inverse assertions. Its compatibility helper recognizes only three
exact measured shared29 inputs and restores their complete original bytes
before those historical comparisons. Modified or unknown bytes are never
normalized. The new integration suite separately verifies the live production
source and every inverse, including altered-candidate refusal. This preserves
the historical assertions without changing any native execution function or
frozen adapter fixture.

The original bitmap source and adapter documents retain their original stage
descriptions as frozen qualification inputs. This document records the later
shared-runner and actual native result; historical source-only results are not
reclassified as machine execution.

## Complete shared29 raw archives and portable replay

All four original shared29 HOST streams are now retained under
`validation/native-linux-bitmap-shared-integration-20261225/raw/`: both full
observation streams and both start/return journals. Their **130,164,968 raw
bytes** compress to **13,798,943 bytes** without changing any source byte.
`raw-manifest.json` binds compressed and original identities, exact newline
counts, the two original HOST reports and 183 complete source inputs.

The portable numerical replay reads all **69,152 observations** and **138,304
journal events** directly from gzip, regenerates the deterministic cases, and
uses the unchanged complete-root observer. It rechecks every result, argument,
root byte, canary, alignment, start and return event under the original
no-execution guard. The actual portable replay passes with zero compilers,
decoders, library loads, subject calls or guests:

```sh
python3 -I -S -B tools/verify_linux_bitmap_shared_archive.py
```

This archive belongs to the two public shared29 runs recorded here. The compact
`checkpoint/` directory preserves its original reports unchanged; its statements
about raw bodies refer to that compact package. The preceding private-candidate
campaign retains its own archival status. Original build admission remains
documented by the build and SAVED reports; portable log replay verifies the
recorded numerical observations and journal completeness.

The `native-linux-bitmap-shared.yml` workflow runs all historical observer
controls, both public native routes, saved verification and portable archival
replay on affected changes.

### Complete-input and stream rejection controls

The archive verifier derives the exact 183-file input union from the unchanged
two-component source collector and checks that inventory and its bytes before
and after replay. Missing and foreign inputs are refused. Each compressed stream
is read once into immutable bytes used by both identity checks and complete
semantic replay. Closed record schemas, exact integer types, duplicate-key
rejection and canonical archive paths prevent incomplete metadata from passing
as a full record.

All 13 dedicated controls pass, including omitted or reordered observations,
extra gzip members, truncated footers, incorrect results, changed guards and
boolean/integer confusion. They use in-memory subsets of the retained original
records; the subsequent full replay independently passes all 69,152 observations.
The original four gzip streams and 12 checkpoint files retain their byte
identities. The control logs and preservation measurements are retained in
[`archive-controls/`](../validation/native-linux-bitmap-shared-integration-20261225/archive-controls/).
The first control harness attempt stopped before running tests because its
fixture selector found no matching row; that failure is retained alongside the
corrected 13-test result.

```sh
python3 -I -S -B tests/test_linux_bitmap_shared_archive.py
```
