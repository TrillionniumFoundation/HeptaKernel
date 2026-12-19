# Ordinary library catalog: signed nanosecond time pairs

This change adds `ns-time-pair` as the ninth component in
`compatibility/hia-bitmap-time-library-components.json`. The previous eight
component blocks remain byte-for-byte unchanged. The existing v2 schema,
compiler pin, metadata profile and `tools/build_hia_libraries.py` are unchanged.

The catalog now exposes the two already implemented exports
`native_linux_ns_to_timespec64` and
`native_linux_ns_to_kernel_old_timeval64`. Each has parameters [7,1], u32 result
3, effects 12, contract 1 and no external imports. The two source-private calls
do not become external import records. Both functions use the explicit LP64
System V pointer/length mutable-view ABI and write the 16-byte LE time pair.

## Preserved identities and observed component evidence

| Item | Fixed Git blob |
| --- | --- |
| Previous eight-entry catalog | a3dd1c045105eeb33873f412500c51a62fbf8ee2 |
| New nine-entry catalog | 90ba4221bc205039e86154ac734cd475f74b7260 |
| Unchanged library builder | 9409ff448da41343935c761ab458cefb1dce706a |
| HIA source | e43b9d61a39a7d3c27772270493eeedefb920d49 |
| Existing ABI document | 32dbd15032d1eeb791683b5046b740970395a238 |
| Original separate compilation report | 98d7c36bbcd135f8a339372a6b811928a63204f2 |
| Original finite C unit result | 3e2cbac17238defde49c0ba6d88a838451579d7a |
| Existing 3,968-byte object | e34be1f63e9d662bcd92c354c760db0689ce061f |

The ABI document stays at
[its existing source-packet path](../linux-ns-time-pair-source-8180/abi.json).
Its pre-execution fields are retained as historical source-stage statements.
The new catalog separately references the
[original C unit result](../linux-ns-time-pair-native-8180/actual-01/actual-result.json).

The original compilation report records two identical builds of this source
within a four-call report covering two components. The original C unit records
one later GCC compile/link and one finite unit process, with no HIA recompilation.
That unit made 312,840 typed calls over 2,607 retained vector entries, two exports,
twenty lengths and three alignments. It compared 42,233,400 complete allocation
bytes. Its linked image contains the entire fixed 2,476-byte HIA text and
672-byte metadata. These are existing observations referenced by this change;
the adoption checker does not repeat them.

The component's finite result leaves exhaustive 2^64 testing, upper machine
return-register bits, runtime-memory snapshots, actual kernel caller adoption
and complete Linux/time-subsystem qualification outside its scope. Existing
entries retain their original contracts and any original failure or unknown
history.

## What the data check actually did

The final checker `aa455cee1c90fdcf047ab729128ffe3210609bd8` ran successfully under
isolated CPython with `-I -S -B`. The complete retained result is
[data-result.json](data-result.json), Git blob
`b14df934281e90a8ac736f2de397b1e28c835e7e`. The original successful terminal is
retained separately. Every input and the checker itself was reread before
success; the saved result was also read back.

The checker first verifies the complete bytes, SHA-256 and Git identity of eight
inputs: old catalog, new catalog, builder, HIA source, ABI, separate compilation
report, native result and existing object. It parses the frozen builder with
Python AST and installs exactly 15 original pure functions plus 11 fixed
constants. Complete source-segment identities are in the report.

The installed functions include the original `validate_manifest`,
`resolve_components`, `select_components` and `canonical_object`. The original
module is never imported. Filesystem helpers, `load_manifest`, `main`,
`build`, `run_compiler` and resource/signal functions are absent from the
isolated namespace. Python declaration preparation is the only bytecode
compilation in this checker. It starts no HIA/C compiler, linker, native target,
guest or library build.

The original parser hooks reject duplicate JSON keys and nonfinite constants.
The original schema and complete typed dependency-graph validation accept the
new catalog without a schema change. All eight old single-component selections
and their combined selection remain identical.

| Requested roots | Resolved components |
| --- | --- |
| ns-time-pair | ns-time-pair |
| bitmap-empty-full, ns-time-pair | find-bit, bitmap-empty-full, ns-time-pair |
| all | The original eight in dependency order, then ns-time-pair |

A future selection of the new component alone would plan two compiler calls.
A future selection of all nine would plan eighteen, within the unchanged
ten-component/twenty-call limit. **No nine-component library build was run.**
The old eight source/object bodies were not rebuilt or requalified by this
adoption. The builder's full filesystem loader and CLI were not invoked.

The original canonical-object function read the existing object only as bytes.
It verified the complete ELF header, section layout, padding, string tables,
symbols, nonoverlapping export spans, empty external relocations and all 672
metadata bytes. The resulting complete text/metadata identities equal the
original compilation record, the ABI expectation and the linked-byte fields of
the original native result. This check does not load or execute the object.

## Exact edit and first data-check failure

[catalog-edit.json](catalog-edit.json) records a single exact replacement:
insert the independent ninth row at the end of the component array and update
the inventory scope sentence. Forward and reverse replacement reproduce the
two complete files. The unchanged 21,305-byte prefix includes all eight original
component blocks. The baseline is retained at
[reference/catalog-before.json](reference/catalog-before.json).

The first isolated data-checker attempt stopped with `NameError: range` when
the unchanged canonical-object function needed that built-in. Its complete
source and original traceback remain under `first-data-attempt/`. Adding
`range` to the checker namespace was the only repair. The final attempt then
passed. Neither attempt called a build/compiler/native function or modified a
prior result. This failure is a checker-binding issue, separate from component
behavior.

## Reproduce the data-only check

Use the pinned existing object and a fresh JSON output path. The object argument
is read as data. Run from the repository root, after setting
`NS_TIME_OBJECT` and `NS_TIME_DATA_RESULT` to those explicit paths:

~~~sh
/usr/bin/timeout --signal=KILL 45s /usr/bin/python3 -I -S -B \
  validation/linux-ns-time-pair-library-adoption-8180/check_catalog_adoption.py \
  --baseline validation/linux-ns-time-pair-library-adoption-8180/reference/catalog-before.json \
  --catalog compatibility/hia-bitmap-time-library-components.json \
  --builder tools/build_hia_libraries.py \
  --source src/linux_ns_time_pair.hepta.in \
  --abi validation/linux-ns-time-pair-source-8180/abi.json \
  --compile-report validation/linux-ns-time-pair-source-8180/reference/root-scalar-compile-report.json \
  --native-report validation/linux-ns-time-pair-native-8180/actual-01/actual-result.json \
  --object "$NS_TIME_OBJECT" \
  --output "$NS_TIME_DATA_RESULT"
~~~

Require successful termination and inspect the complete terminal output. The
recorded invocation, its original terminal, selected declaration identities and
all input bindings are retained in this packet. The change does not modify the
root README, ledger, kernel image, default dispatch, ordinary32 owner/loader,
gate catalog or guest execution path.
