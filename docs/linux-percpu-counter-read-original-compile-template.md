# Counter-read original-compiler template

This package is **source only**. It prepares an inactive observer for two original
ordinary-views compilations of the unchanged counter-read HIA. It has not been
AST-parsed, imported, run or submitted to CI. No compiler, HIA model, linker,
provider, native entry, library or guest was executed while preparing it.

The candidate is `tools/check_linux_percpu_counter_read_objects.py.in`, Git
`bccb776740a40360265b38ea1d5ee19f404f50f0`, 41596 bytes, SHA256
`5b1af74e4425d925f43b61a5a88eb0744db75bc454634b07caf0ec372b971603`. The exact input catalog is
`compatibility/linux-percpu-counter-read-compile-inputs.json`, Git `16cb48b233f42cab1be0403f61a05930f6a475dd`.

## What is fixed

The HIA remains `194197f3b1a5be924c018c2ea7ea2894670f3e2c`; its ABI remains
`743884a9dd93a5e10b3edea882c61d7148bbc1f4`. Both public operations take a
stable ordinary readbuf8 and a disjoint mutbuf8, returning a private u32 status.
The identity entry preserves every count bit and covers both read configurations
and UP read_positive. The separate SMP-positive entry clamps signed negatives.
No compiler observer implements the preceding live READ_ONCE capture or
authenticates CONFIG_SMP or the selected caller.

| Item | Frozen contract |
|---|---|
| Profile | hepta.hia.program.link-views.v1 |
| Compiler | 810457 bytes; SHA256 58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4 |
| Original directory | Exactly43 files, all read before and after compilation |
| Restorer | Original1c4428deba4c90d10159d0b0e405b1edd75a105e, unchanged |
| Restored selection |43 ordinary toolchain files plus one original qualification report |
| Public parameters |[6,7], four machine words per export |
| Result/effects/contract |u32 code3; read/write/trap mask14; contract1 |
| Metadata |Two ordered HIALVW01 records,32-byte header and320-byte stride;672 bytes |
| Imports/relocations |Zero imported providers and zero external CALL relocations |
| Frozen source text |4 functions,16 blocks,54 typed lines plus1 unit store,16 terminators,71 statement lines,4 local calls |
| Planned executable calls |Only original58c compiler twice,120 seconds each, empty PATH and LC_ALL=C |
| Linker/model/target calls |Zero |

The two exports are
`native_linux_percpu_counter_read_snapshot` and
`native_linux_percpu_counter_read_positive_smp_snapshot`, in that order.
The compiler lock, profile, effects, six-word rule, original helper suffix,
source model and HIA/ABI are unchanged.

The original ordinary-only restorer is not copied or patched into this package
and is not invoked by the observer. A future separately reviewed preparation
can use that exact restorer. It validates the complete retained b74a archive:
262 original tar members,698 logical identities and the original16 part
transport, then selects the same44 files. Its49-file restoration result includes
the44 selected originals, four custody input copies and its original report.
It never executes restored files. The observer checks that unchanged report and
every artifact; it then independently checks the43-file toolchain qualification,
four identical original compiler images, original source bodies and lock.

## The current stop is deliberate and remains closed

`PREREQUISITES_SHA = None` remains the original early stop. After standard
argument parsing and checking Python -I -S -B, the entry rejects this value before
project-file reads, path-based output creation, helper loading or any child
process. Merely giving a pathname to a report cannot bypass the fixed digest.

The pending document
`compatibility/linux-percpu-counter-read-compile-prerequisites.json.in`, Git `935e1ed447301de24b88cc2e59ef1646f9bce376`, names the known
source, ABI and core but keeps every actual model/report/review path, identity,
count and observed object slot null. It is not an execution qualification.
The immutable static HIA/driver reviews also retain their original null actual
reports; later success must not be retroactively written into those originals.

The qualification contract requires a real completed original07d3/17640 model
receipt and a real independent saved-data numeric review. The model must bind
the exact19 source inputs and all24 original files, with23 artifacts excluding
the raw report. All initial identities and mode0600 are reread. Its observed
entry/return/attempt/refusal counts must agree with the future qualification
document; six pre-entry alias refusals stay distinct from HIA returns. The
ordinary-case ceiling3000, original step limit2000000 and call depth32 stay
unchanged. Planned1080 cases are not a substitute for observed counts.

The future saved review must identify that same original model report, affirm
complete original-byte reread without JSON/trace rewriting and have the exact
read-review schema and status. Its ten execution counters must all be integer
zero. Both model and saved review must keep live CPU/lock/SMP/publication,
READ_ONCE, count producer, configuration, caller selection, IRQ/migration and
counter-update claims false. Full Linux acceptance remains HOLD.

No actual read model result, saved-data review or compiler result is included
here. A future bound revision must be explicitly reviewed and byte-pinned;
this template does not patch itself or another script at runtime.

## Source closure and original evidence

The catalog contains34 exact files totaling1272390 bytes. It includes all18
model dependencies, the complete07d3 driver, its peer2b34 and root17a reviews,
the fixed five HIA products and nine original derivation snapshots, and the
original compiler/observer/restorer lineage and retained archive identities.
Its full table supplies every repository-relative source pathname and all
byte counts, SHA256 and Git blob identities. The source root must contain those
exact bytes at those exact paths; a newer document must not silently replace
a pinned old snapshot.

The HIA source review is root434175e3f69df7ab3d566dd2601152aa19db09be. The model
source peer is2b34bd54d7144cb796fc7195c0fe3ed2a4e53b5d; the actual static root
review is17a87c5ef30cf08885e4246bfdc16bfad6ad5cd9. These are source reviews,
not successful model invocations. The source manifest's original
SOURCE_ONLY_NOT_AST_PARSED_OR_EXECUTED status and its null actual-result fields
are checked without modification.

Future CLI roles remain those of the original observer:

- `--repo`: the exact34-file source closure and catalog, separate from output.
- `--restored`: the original ordinary-only restoration root.
- `--evidence-root`: exact original model and saved-review files.
- `--prerequisites`: the separately frozen actual qualification document.
- `--output`: a fresh directory disjoint from all three input roots.

The same argument set currently stops at None. This document does not activate
a command, workflow or repository ref.

## Complete object and receipt checks retained

Only the exact copied original compiler becomes mode0500; the original
restoration stays data. Original source bytes are fed directly on stdin twice.
No wrapper source, concatenated HIA, generated stub or modified producer is
substituted. Both complete stdout objects must match, both exits must be zero
and both stderr streams empty.

The unchanged `source_signatures` and `canonical_object` from fixed frame
helper9db079c9cea596c818119c425f3d9ce5ee15a585 remain the object checks. They
validate the original ELF64 canonical header and eight sections, complete EOF,
padding, strings, both export symbols/spans, empty relocation section and the
whole672 metadata bytes, including names, argument types, results, effects,
symbol indices, call counts and contracts. The whole text identity is saved.
This is relocatable-object evidence; no static link or entry execution occurs.

All34 source files, self/catalog/prerequisite/restoration/prior report copies,
all actual model evidence, four original compiler streams and original.o are
retained. Before PASS the observer rereads the original43-file toolchain,
each original input, each saved copy against its initial identity and mode,
both stdout objects against the saved original.o, and the complete output
inventory. The original BaseException failure path removes an unverified PASS
before fallible secondary inventory/report work and removes partial failure
receipts when writing fails.

The success path is statically expected to contain74 regular files:34 repo
copies, five common input copies,24 model originals, one extra model-driver
copy, one saved-review copy, three ordinary source/ABI/compiler copies, four
compiler streams, original.o and the final report. This is a path-count
derivation, not an observed inventory. No archive/log cap is changed or
introduced by this template; any future transport must respect its separately
reviewed existing limits.

## Whole-source derivation

The immediate original is fold0cb194ca704c9c2bd8e7095a53b6f50889444d44
(38248 bytes); its earlier two-call baseline6290864e2e3d2d776c5a132c0d50686367733417
is also fixed. Five complete substitutions cover the header,
ordinary_observation_abi, check_source_reviews, check_prerequisites and main.
Reversing them restores every original fold byte.

Twelve complete definitions remain byte-identical to both baselines:
need, identity, read, save, json_bytes, frame_functions, views_inventory,
inventory, exact_id, under, exact_json and check_restoration. The frame loader
retains exactly the original ten definitions and seven constants. Its dormant
VM/user observer definitions do not acquire a call path; the new main still
invokes only the ordinary signature check, two original compiler calls and
canonical_object.

The source relation contains all five full before/after texts. Generic
JavaScript byte/JSON/text comparisons established the identities and inverse;
there was no Python AST or candidate evaluation. An earlier incomplete raw
fragment backup443a4f842dd7680e5d13d97db11e8fd42751952e was saved while waiting
for the actual root review. It was never run and is not a qualification.

The present deliverable supplies source for independent review. Actual model
evidence, independent saved-data evidence, compilation results, stack bounds,
live atomic capture and real caller/runtime integration remain separate.
