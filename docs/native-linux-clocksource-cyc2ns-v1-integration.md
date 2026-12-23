# Native integration of the bounded clocksource_cyc2ns value leaf

This increment connects the published supplied-value conversion to the existing
ordinary time qualification driver. The source leaf remains the exact component
published at f955b63efb95b891090e258785383ce2fcad6728. Its original 14 source
controls and 4,964 wide-integer vectors passed in that separate cohort. This
integration candidate has not yet run controls, compiled an object, loaded a
subject library, or made a native call.

## Public value and buffer contract

The one export is native_linux_clocksource_cyc2ns_v1. Its arguments are cycles,
raw_mult, raw_shift and an output byte view. The three scalars retain all 64 raw
bits at the caller boundary. The leaf uses the low 32 bits of mult and shift,
requires an exact 8-byte output and a normalized shift below 64, multiplies
modulo 2^64 and performs a logical right shift. Success returns zero and writes
the complete little-endian 64-bit result. A result with its sign bit set is
successful signed-result data. Refusal returns the u64 representation of
-EINVAL and preserves the entire output root.

The ABI parameter codes are [1,1,1,7]: three scalar words plus the output address
and length, five flattened words in total. Result code 1, effect mask 12 and
contract 1 use the existing ordinary u64 admission path. There is one export,
no import, no relocation and 352 bytes of composition metadata. The shared
static helper remains the exact 8ee2dcae191015a71a8301a4559e853da09a16a6 source.
No bool admission rule changes.

The pinned Linux definition is clocksource_cyc2ns in include/linux/clocksource.h
at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. The bounded wrapper explicitly
rejects normalized shifts of 64 or more; that refusal does not claim a Linux
result for an undefined C shift.

## Corpus adapter and complete source inputs

tests/linux_clocksource_cyc2ns_native_cases.py imports the original cases and
independent integer reference normally. It preserves every original ID, origin,
raw scalar and output byte, while cloning each mutable output for a caller. Its
expected function delegates directly to the independent reference. It does not
import the author, compiler, linker, decoder, ctypes or the native driver.

The adapter also names all 13 original author data pins. Its reader verifies
canonical relative paths, regular files, complete byte size, SHA256, Git blob
identity and mode, with a before/after file identity check. For any component
other than clocksource_cyc2ns it returns an empty set before converting or
reading the root. The generic source_paths function invokes it only for this
component, before its existing AST dependency walk. Eight pinned Linux headers,
the complete source-storage precedent, the complete interpreter parent, the two
compiler text fixtures and the profile lock remain actual source inputs.
Overlaps are deduplicated as paths; 13 pins does not imply 13 newly added files.

The source-control inventory is a bounded union of the preceding 129-file
control inventory, the original 22-file cyc2ns cohort, the adapter and its
controls, two exact historical data fixtures, the current unified launcher and
this document. The candidate union contains 144 paths; preparation must measure
and bind that exact union before any control execution. This is a source-control
inventory, not a claim about the later native build closure.

## Preservation of the previous shared implementation

The native driver is derived from 115c9e277ea5955e5e4f543a229530b25d4eaf03 by
four exact edits: the component registration, corpus registration, conditional
author-data reader and a component-specific alignment branch. The complete
loader, guarded allocation, flattening, observation, replay, ELF verification,
static gate, text binding and stack-analysis functions remain unchanged.

All 66 preceding shared control test methods are retained byte for byte. Their
historical assertions operate on explicitly byte-inverted native and CI
ancestors. A complete copy of the prior shared controls is retained as data.
The original five-branch launcher is also retained as an exact data fixture.
Neither fixture is imported as executable code. Current-candidate checks inspect
the actual new registry, five-word ABI, data reader, alignment selection,
observer behavior, Make recipes and workflow. The actual static module is
unchanged and is never replaced by a monkeypatch.

The new shared-control plan adds 12 integration methods and the 14 separate
adapter/model methods, for 92 tests total. These are source, integer-model,
filesystem-identity and synthetic-observation checks. They do not execute HIA,
native machine code, a library load or a gate. The original 14 HIA-source
controls are retained as inputs and are not scheduled again in this local
integration-control cohort.

## Alignment and complete observation scope

Only clocksource_cyc2ns selects alignments 0 through 7. Existing buffer
components keep their previous two alignments; scalar-only components keep
alignment zero. The same original GuardedRoot and validate_observation functions
retain the prefix, full payload and suffix for every call. The output root is
logical argument index 3. A zero-length view still has a zero-length payload,
with its two guard regions preserved.

The original corpus has 4,964 unique rows: 4,750 successes and 214 bounded
-EINVAL cases. There are 40,528 total payload bytes across one pass. A future
eight-alignment ordinary native cohort therefore plans:

| Quantity | Planned count |
| --- | ---: |
| Native entry calls and physical roots | 39,712 |
| Started/returned journal events | 79,424 |
| Successful calls | 38,000 |
| Refusals with the full output preserved | 1,712 |
| Complete payload and guard span bytes compared | 3,004,784 |

These are arithmetic plan counts. Actual native qualification must come from a
new admitted object, complete per-export stack evidence, a sealed loaded image,
the complete raw journals and buffer observations, and the independent saved
verification. No prior source or sibling-component run supplies native credit.

The integration controls exercise the same observation validator with synthetic
roots and independent expected values, including all eight alignments. Mutation
controls cover complete output/guard changes, omitted or wrongly indexed roots,
incorrect addresses, raw high-word loss and confusing signed result bits with
the status return. Synthetic addresses and events are explicitly separate from
actual loaded addresses and native call records.

## Existing source launcher and CI entry

tools/run_linux_ktime_leaf_checks.py gains a sixth component configuration with
the 22 original cyc2ns inputs and the unchanged ClocksourceCyc2nsTests class.
The old five configurations and their 80 pins are preserved; the combined table
has 90 distinct pinned source paths. The new branch records the cyc2ns source
commit while the old branches retain their original source checkpoint. All
existing isolation, bytecode-cache redirection, immutable staging, original
stream retention and execution-denial logic remains unchanged.

The Make fragment adds test-linux-time64-clocksource_cyc2ns-source, delegating to
that existing launcher under the same logged -I -S -B recipe. The workflow adds
only the component matrix member and both event filters for the nested cyc2ns
Linux header and historical control fixtures. Its compiler restoration,
ordinary build/run/verify commands, job bounds, artifact retention and other
component paths remain unchanged. No workflow dispatch is part of this work.

Preparation and source-only requests must be reviewed and executed in a fresh
private root. Later ordinary build, run and verify requests must bind the actual
measured source/tool closure and be released in order after their preceding
evidence is reviewed. This file records the source candidate; completed results
belong to the corresponding immutable execution capsule.
