# Ordinary workspace RAM admission host campaign

## Status and scope

The RAM component has a complete independently preserved local static
`COMPILED` result. The ordinary behavior campaign remains **UNEXECUTED**.
The production HIA, ABI, both original providers, static builder, and
compile-only workflow are unchanged. This host successor freezes only the
three object constants from that result; all host functions, the case stream,
and the behavior workflow remain byte-identical to the reviewed PENDING
author checkpoint.

The original 325,142-byte native report has SHA-256
`3313db9db8d7a066322cb5709d4a76cf00cf2a9fe1f93c81170f2e1cc8dd323c`
and Git blob `e604f26c389887ec5236fbb57822b680744a85fa`. Its complete bytes
were read back independently before adopting the constants. It binds the
exact HIA/ABI and corrected strict builder below, all 10 object compiles, all
three original gates, the entire three-object graph, and all four export
bounds. The original locked producers were reused for this local static run;
this is not a claim that the future behavior workflow's five cold producer
bootstraps have already run at its new HEAD.

| Complete original object | Bytes | Frozen SHA-256 |
| --- | ---: | --- |
| Caller | 29,968 | `eb2c5251d4728ffc08180fd3982a3b566fac63048c0b955b0de3735693113634` |
| E820 provider | 12,864 | `cc6d747a078c94fdb64dd9f7fa13a6e4f3919312aa6fcd066859d68ce17e0a27` |
| Reservation provider | 8,832 | `f1e356561bd48419e693619a25a969d7d1a6935900a96478c6ce5ea9644bccc5` |

| Complete export | Native transitive bound C | Required `3 * (C + 8) + 4096` |
| --- | ---: | ---: |
| `native_default_task_workspace_admit` | 9,992 | 34,096 |
| `native_default_task_workspace_check` | 10,344 | 35,152 |
| `boot_native_e820` | 6,456 | 23,488 |
| `boot_native_reservation` | 4,776 | 18,448 |

All four bounds pass the unchanged 65,536-byte standalone policy. The original
report records no subject library load, subject/provider entry, physical
operation, or guest execution. It does not establish behavior, resident fit,
or any whole-image stack proof.

No Python preparation, native compilation, ordinary subject call, privileged
entry, or guest run was performed by the host author. The mandatory counts
below remain design requirements. Successful preparation alone is model
evidence. Successful static compilation alone is object and stack evidence.
A behavior PASS requires all ordinary calls, full buffer checks, immutable-code
readback, and complete replay. The guard rejecting any unresolved `PENDING`
pin remains in the host; the tested bytes cannot supply their own identity.

The component checks ordinary input data about the interval
`[0x61f000, 0x721000)`, containing 258 pages. Its proposed payload is
`[0x620000, 0x720000)`. A matching record does not authenticate the boot source,
establish physical ownership or an exclusive workspace lease, create mappings
in either task CR3, retire an old loader alias, complete a physical zero, or
authorize a live commit. Those integration obligations remain open.

## Exact source boundary

The host consumes the existing production pair:

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `src/default_task_workspace_memory.hepta` | 38,130 | `5dcf845ad4698685c0b9fc055e77bc38483063aee64b2354dd135e0057c9650b` |
| `compatibility/default-task-workspace-memory-abi.json` | 34,135 | `0b9dcea200c6f0b8c6a1413d3c247d6cf68afb4decac44eb2c34e80f0969445c` |

The host imports the two new independent model files and the unchanged pool-pair
oracle used only for the existing boot data rules. It does not interpret HIA as
its byte oracle. The independent E820 coverage algorithm uses interval union;
the reservation model retains the original provider's overlap predicates and
error precedence.

| Model input | Bytes | SHA-256 |
| --- | ---: | --- |
| `tests/default_task_workspace_memory_oracle.py` | 15,038 | `880ade1b980ccc2b422f54e769c07a3bfd7993065bebe54b15a44e00694c335b` |
| `tests/default_task_workspace_memory_cases.py` | 36,453 | `2bfee58abad49696985a53a869849a55daa399e32222c897f9d1c7a0524e49d2` |
| `tests/default_task_pool_pair_oracle.py` | 26,379 | `0806276596431574f1948bd6660f9a482ef4eae491234a85a490a75186e8d8d4` |

The model's seven complete source identities include both production inputs,
the original pool-pair HIA and boot oracle/document, and both original
`e820_region` and `reservation_gate` sources. The host checks their full bytes,
Git blob identities, and SHA-256 values before preparing any inventory. It also
checks the imported module paths and the case module's exact oracle pin.

The complete host source closure includes the original builder closure, all
three model modules, both model documents, the host, this document, the behavior
workflow, the unchanged compile workflow and compile document, and all seven
explicit model inputs. The native subset must equal the same-HEAD builder
source inventory. All source copies are saved and read back before and after
execution. No missing document or dependency is silently omitted.

## Actual ABI and legal allocation contract

Only the two public RAM admission exports are called by the host:

| Entry | Ordinary roots in argument order | Native ABI words |
| --- | --- | ---: |
| `admit` | read-only boot 16,384; mutable record 24,576 | 4 |
| `check` | read-only boot 16,384; read-only record 24,576; mutable work 24,576 | 6 |

Each root is a separate actual `ctypes.create_string_buffer` allocation with a
64-byte prefix guard and a 64-byte suffix guard. The complete supplied payload
includes its allocation tail. Every declared length is bounded by that actual
payload, including malformed-length cases. The normal size is still backed in
full when a declared size is smaller. Larger declared sizes receive a larger
real allocation. No pointer is fabricated from the modeled physical interval,
and no address returned in a record is dereferenced.

All simultaneously live allocation intervals, including guards, must be
disjoint. Both read-only roots of `check` remain fully byte-identical. The
mutable root is compared in full, not only through its header or declared
extent. All allocation tails and every guard are compared as well.

The 27 shape cases are ordinary fully allocated inputs. They do not use
`PROT_NONE`, inaccessible pages, invalid pointers, deliberate exceptions,
modified machine code, or protected-memory probes. There are no separately
compiled C fixtures or source mutation controls in this campaign.

## Fixed static prerequisite

The behavior workflow reproduces the complete original five released producer
profiles. The original core and kernel checkout identities remain
`f33d8da316de8fdf27b504371f1a5310997ff548` and
`565ee9bb13c06e6aaf748611747617379b76c4c2`.
The original producer programs and their own native gate loaders remain part of
that existing workflow. This document makes no whole-process claim that every
loader is absent.

The complete RAM graph is unchanged:

| Requirement | Exact count or rule |
| --- | --- |
| Final whole objects | caller, original E820, original reservation: 3 |
| Ordinary ABI records | 6 |
| External relocations | 2 |
| Bound exports | both caller exports and both original provider exports: 4 |
| Ordinary metadata bytes | 2,016 |
| Original prelink object capacity | 24 |
| Independent original provider reference compiles | 4 |
| Final double compiles | 6 |
| Total object compiles | 10 |
| Original native gates with these inputs | 3 |
| Stack capacity | 65,536 bytes |
| Stack formula for every complete export | `3 * (export_bound + 8) + 4096 <= 65536` |

All four complete export graphs must be analyzed. A failing export is retained
in the report; rejection occurs only after recording all export attempts.
Original source/body adapters, complete original provider object equality,
whole text, metadata, relocations, sealed inputs, tools, source closure, and
complete output inventory are all checked by the unchanged strict builder.

Six complete compile workflow steps are inherited byte for byte, including the
same-HEAD receipt and failure preservation. The host independently extracts each
complete named step from both workflow files and checks exact bytes and its
frozen SHA-256 before preparation or saved-result validation:

1. Require exact clean HEAD and materialize original producer inputs.
2. Freeze complete source and tool identities without subject execution.
3. Reproduce all five unchanged released producers and retain command logs.
4. Reproduce both whole providers and statically bind the double-compiled
   three-object graph.
5. Reread every producer and subject artifact and require same-HEAD COMPILED.
6. Preserve complete or partial command and output identities.

A historical static receipt remains a pre-behavior snapshot with zero subject
entries. Its counters are not rewritten after the behavior stage. The final
behavior receipt explicitly identifies that temporal boundary.

## Complete campaign inventory

The case stream is `retained-lifetime-v1`. It has variable argument count:
two roots for `admit`, three for `check`. There is no development filter or
subset mode.

| Mandatory inventory | Designed count |
| --- | ---: |
| All caller entries | 5,209 |
| `admit` entries | 1,068 |
| `check` entries | 4,141 |
| Categories | 24 |
| Root arguments | 14,559 |
| Actual same-allocation reuses required | 192 |
| Distinct root allocations required | 14,367 |
| Complete lifetimes | 5,129 |
| Maximum simultaneous live roots | 3 |
| Maximum simultaneous payload bytes | 65,608 |
| Maximum simultaneous guard bytes | 384 |
| Full argument payload bytes, one side | 315,362,885 |
| Full pre/post payload bytes compared | 630,725,770 |
| Full pre/post guard bytes compared | 3,727,104 |
| Retired nonargument roots | 0 |
| Pure original-protocol examples, separate from callers | 63 |

The counts are derived from the immutable cases source and checked again while
iterating the complete stream. They do not become actual-call counts merely
because a model inventory was prepared.

The ordinary cases cover complete canonical boot constraints, RAM coverage,
overflow, module exclusion, original provider refusal order, record clearing,
full snapshot preservation, padding, late partial writes, and every word
position of the 24,576-byte record. The original provider behavior is retained,
including validating every row before choosing an already-known conflict and
the reservation provider's endpoint rule for `reserved == pages`.

The separate 63 pure protocol examples consist of 30 E820 and 33 reservation
examples. They retain complete before/after data, declared lengths, original
u32 result, and model stage. They require zero subject and provider entries and
are never added to the 5,209 native entries. They do not inject replies into the
native graph. No claim is made that a high-bit u32 return was executed by the
original providers; their complete frozen sources return the original small
status constants.

## Retained roots and retirement

A reused root keeps the actual same allocation and pointer. Its complete
payload must equal the preceding actual post-state. The runner never resets it
from the model before a later entry. Its prefix/suffix guards and complete
allocation address range are checked again.

Root identifiers are unique over the entire campaign. Once retired, an
identifier cannot reappear. A new identifier may receive an allocator address
that belonged to a retired allocation; it may not overlap any still-live root.
Each lifetime retires all its roots together after complete post-state
journaling and validation. The case stream requires 32 three-entry success
histories and 16 two-entry late-refusal histories; these account for all 192
actual root reuses.

The generic reader also checks dormant roots if any exist. This particular
inventory has none at retirement and requires both dormant byte totals to be
zero. It cannot borrow the prior transition campaign's 48 dormant roots or
different lifetime counts.

Host allocation retirement is Python test storage management. It is not HIA
physical page reclamation, a loader retirement event, a workspace lease
handoff, or evidence that a live task stopped using the modeled range.

## Four journals and failure accounting

The runner writes four separate journals:

| Journal | Complete information |
| --- | --- |
| `roots.jsonl.gz` | Each before and after row, all root IDs, full guarded bytes, addresses, lengths, lifetime, and return bytes |
| `attempts.jsonl` | The call about to occur, exact ABI entry, argument locations, and full-before hashes |
| `returns.jsonl` | A normally returned full-u64 result and full-after hashes |
| `retirements.jsonl` | Every retired ID, complete final guarded hashes, and confirmation that byte validation preceded retirement |

Before a call, all actual live root bytes are recorded before byte assertions.
The attempted counter and progress record are written before the export is
entered. Immediately after a normal return, the completed counter, returned
result, and complete actual bytes are recorded before semantic assertions.

Every u64 result is represented as its exact decimal string and its original
eight little-endian bytes. Model integers in diagnostic paths use the same
encoding. A JavaScript or JSON floating-point number is not used to preserve
full-u64 results.

A Python exception writes a FAIL report and the known attempted/completed
boundary. A terminated process may leave a pending attempt or incomplete gzip
stream; the always-preserved command outputs, progress record, and raw journals
remain evidence of that boundary. A pending attempt is not assumed to have
returned. Partial files never establish a complete count.

Replay consumes exactly two root rows and one attempt/return row per expected
case, together with the retirement rows required by the lifetime stream. It
recomputes the independent oracle, compares the complete case inventory,
checks real address continuity and all full payload/guard bytes, and requires
EOF for all four journals and the prepared case inventory. The separate pure
protocol file also has a strict full replay and EOF check.

Replay constructs no subject `CDLL` and adds zero subject or guest entries.
The model still runs during replay; that computation is not new native
behavior. Full file identities and the exact saved set of output files are
checked before accepting a saved PASS.

## Immutable native image custody

Before loading, all three independently frozen object SHA-256 pins must match
the strict report's complete objects in the original order. `PENDING` is not
a wildcard, and the tested bytes cannot be used to learn their own pins.

The exact shared library is copied to the existing sealed memfd mechanism with
seal value 15. The runner requires the complete file bytes to match the strict
report, binds all four export addresses to one actual load base, and checks the
original complete three-object text/relocation/metadata binding.

The complete loaded text is compared before and after every ordinary caller
entry and again after replay. All four export addresses remain fixed. The
original file and sealed file are read back as well. Only the two RAM caller
exports are invoked by the host. The two original provider bodies remain
present and are reached through the unchanged caller graph.

Model import-path counts describe the independent oracle's branch attribution.
They are not separately instrumented native provider call counts. The absence
of independent provider counters does not mean that the original providers
were absent from the native graph.

## Workflow sequence and outputs

The narrow workflow uses
`codex/hia-task-workspace-memory-behavior-*` for push branches and an explicit
matching job guard. The prefix intentionally has no `-normal` component.
Manual dispatch on an unrelated branch does not bypass the job guard.
The path filter watches the workflow itself and `src/**`,
`compatibility/**`, `tools/**`, `tests/**`, and `docs/**`.

This authoring review establishes only the new workflow's own positive and
negative branch cases. Root must run the current complete repository workflow
catalog selector before publishing; this package does not claim that all
other workflows are already excluded.

The ordered stages are:

1. Verify exact clean HEAD, materialize the original locked producer inputs,
   and freeze original static sources/tools.
2. Prepare all 5,209 case rows and the 63 pure protocol examples. This stage
   has zero producer, subject, provider, privileged, and guest entries.
3. Run the complete unchanged five-producer bootstrap and 10-compile/3-gate
   static prerequisite, then require its complete same-HEAD receipt.
4. Run the complete ordinary host campaign using the prepared inventory.
5. Run saved-result replay without new subject entries.
6. Require exact final counts, all four complete stack proofs, full source and
   output custody, clean source state, and the same `GITHUB_SHA`.
7. Preserve all complete or partial static and behavior outputs and upload them.

The behavior command wrapper saves its exact argv, start/end times, return
code, and complete stdout/stderr. Timeout or nonzero exit remains a failure;
the wrapper does not synthesize a behavior PASS.

| Output directory | Purpose |
| --- | --- |
| `build/default-task-workspace-memory-prepared` | Full source copies, seed, case inventory, pure protocol inventory, preparation report |
| `build/default-task-workspace-memory-native` | Unchanged complete native objects, static binding, all four stack analyses |
| `build/default-task-workspace-memory-host` | All actual root journals, progress, source copies, host report and zero-call replay result |
| `build/default-task-workspace-memory-behavior-commands` | Complete prepare/host/replay command records and stdout/stderr |
| `build/default-task-workspace-memory-behavior-ci` | Same-HEAD final receipt and final source state |
| `build/default-task-workspace-memory-behavior-preserved` | Always-generated identity inventory and actual partial boundary records |

The upload also retains all original five producer directories, original
static command/preflight/source-state/environment/receipt/preservation
directories, and exact relevant source, model, workflow, and document files.
No static or behavioral failure removes earlier original outputs.

## Limits of a future successful ordinary receipt

A future complete PASS would establish the tested byte semantics and
full-root preservation of the two ordinary exports against the original
providers. It would still leave `runtime_qualified=false` and
`full_linux_acceptance=HOLD`.

The receipt keeps false or zero all physical ownership, authenticated boot,
exclusive bootstrap, exclusive lease, both-CR3 mapping, full 3,072-PTE mapping,
interrupt exclusion, loader retirement, physical zero, zero-before-retain,
physical publication, live commit, and actual syscall completion claims.
Neither an early refusal preserving an old READY record nor a late mismatch
leaving a READY work record grants new authorization. No intermediate
publication point or atomicity is observed by this normal-return campaign.
