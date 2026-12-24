# Neutral prelink192: independent bounded name index

The new candidate preserves the prior separately qualified indegree topology gate unchanged except its resolver f15; one f19 slot helper is appended. It is an explicit independent neutral metadata profile, not a replacement for any original gate, not an application link, and not kernel/production acceptance.

## Cost and equivalence

Original f15 visits R² record pairs, and checks R×E names when E entries are exports on completed valid input. At the exact original R=1024 limit, that is 1,048,576 record pair visits for the dense all-export fixture. Prior measurements isolated f16 reverse-chain cost but left this dense resolver untouched.

New f15 uses a 2048-slot table of 8-byte entries in the previously zero [112736,129120) tail of the existing workspace, with no capacity or layout increase. The original parser accepts at most 1024 records and prevalidates the 1..128-byte name length. Hashing is solely a bucket choice (polynomial base 131 modulo 2048). Every unequal-name collision probes the next slot, and every candidate slot uses the original full exact same_name byte comparison; no hash equality is treated as name equality. Each occupied slot stores the first export's 1-based record ordinal (1..1024) and a duplicate flag at bit 11. At most half the table is occupied, irrespective of names, so probing terminates within 1025 slots even under pathological collisions. It is not a worst-case-linear algorithm or an adversarial-input performance claim.

The building pass visits exports in actual record order and never emits any error. It retains the earliest export index and marks duplicate names. Querying then visits every actual record in exactly the previous order, including exports, checks duplicate first (9), then missing import (10) then original full same_signature (8), then writes the exact old 1-based binding and original dependency matrix using the unchanged original row-selection arithmetic. This is the same information the complete original scan observes at each record. Induction over the query order gives the same first error and successful binding prefix, not merely the final success graph. All resolver exits clear every temporary slot, preserving prior scratch bytes even after earlier successful imports followed by rejection. All non-resolver errors remain before resolver entry; the preserved f16 retains the exact prior ordering, cycle return and temporary-gap restoration. The two temporary areas do not overlap. No name bytes, ABI records, external candidate object or input mappings are modified. The original dimensions, original 16MiB/1MiB bounds and 192/1024 limits remain unchanged.

Independent bounded model exhausts 299,592 ordered record lists of lengths 1..6 with deliberately all-colliding distinct names and two signatures, preserving error and prior successful binding prefix. The model is not native execution. On the fixed dense 1024 actual fixture names, independent probe count reconstruction shows 1024 occupied slots, 2048 insertion/query lookups, 570 unequal-name collision probes, maximum seven probes; these counts are static reconstruction, not native instrumentation.

## Actual locked qualification

35 exact previous cases per cold candidate (20 positive,15 refusals) through the original shape/capacity/ELF/ABI/relocation/type/effect/duplicate/missing/cycle boundaries, input/output and *entire workspace* hash-identical to old exact qualification, with independent order/workspace/guard oracles and two identical cold machine builds. Seven additional actual multiple-fault cases are composed exclusively of the previously approved neutral fixture archive bytes: missing-before-duplicate (10), duplicate-before-missing (9), signature-before-missing/duplicate (8), missing-before-signature/duplicate (10), duplicate-before-signature/missing (9), and valid earlier import binding followed by missing (10) or duplicate (9). Both cold candidates preserve complete original failure workspace with unchanged output. The previous 19 inaccessible/no-touch probes per arm pass, as do four original 131072-byte protected user-stack cases per arm including the 4096-byte verified caller reserve and two actual guard faults. The static original raw 35896 and conservative 111808-byte user-space stack bound remain exactly the same. These are not kernel stack qualifications. The new separate lock and public opt-in helper additionally replay the exact dense1024 and prior-bound-import failure; both preserve exact previous whole scratch bytes.

Four counterbalanced timing blocks compare the fixed indegree predecessor against the new candidate, 72 actual native metadata calls on the prior exact neutral inputs. Medians in ms:

| Case | Indegree192 | Indexed192 | Old/new ratio |
|---|---:|---:|---:|
| 32 forward | 4.287 | 2.277 | 1.88 |
| 32 reverse | 5.781 | 3.872 | 1.49 |
| 64 forward | 14.073 | 5.268 | 2.67 |
| 64 reverse | 18.773 | 4.956 | 3.79 |
| 128 forward | 59.832 | 11.356 | 5.27 |
| 128 reverse | 53.210 | 9.346 | 5.69 |
| 192 forward | 151.317 | 17.687 | 8.56 |
| 192 reverse | 121.869 | 17.011 | 7.16 |
| Dense192 / 1024 records | 1135.752 | 28.352 | 40.06 |

Wall time includes the direct native metadata gate call, not the gate compilation and not end-to-end kernel construction; the measurements are shared-host engineering observations, with full sample variation retained. These are actual native gate calls, not timing the mathematical model. The dense result establishes a large improvement on this qualified fixture, not a guarantee for poorly distributed names, real systems, or other metadata populations. Preserve the independently-qualified previous two profiles, do not automatically choose the new gate or claim universal speedup. No candidate object linking/compiling/execution, giant274, other unknown or system graphs, real kernel or production use was performed.

`author.py` reconstructs the separate source, `run.py WORKSPACE OUTPUT` replays the original archive including exact error/whole workspace verification, and `reconstruct.py` reconstructs the full split receipt. The new pinned helper is `tools/hia_view_prelink192_index.py` plus its separate lock.
