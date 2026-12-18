> Native update: the constant-range revision passed the complete 929-call standalone ordinary host campaign: 155 successes and 774 expected refusals, followed by saved-record verification with zero new subject calls. All 2,359 live allocations, 3,716 journal records and 1,858 source checks were independently rechecked. The measured build254 stack requirement remains 51,616 bytes under the unchanged 65,536-byte policy. See the [full native evidence](../validation/task-accounting-owned-group-host244-292/README.md) and [original build evidence](../validation/task-accounting-owned-group-build254-281/README.md). The source-only qualification paragraphs below describe the original historical milestone; real kernel event provenance and full Linux acceptance remain open.

# Fixed two-member ordinary accounting owner

This component owns two supplied accounting records through initialization, sequenced updates, one-time sealing and complete collection. It composes the existing leaf reducer and group collector. It establishes a record protocol for ordinary, exclusively owned buffers. Identity issuance, trusted kernel measurements, task death, reaping and resource reclamation remain outside this component.

Qualification is source-only. The accompanying immutable receipts record the actual author, static and independent-model commands. This document grants no compiler, linked-native, stack, host, CI or full-Linux acceptance. The existing 65,536-byte stack policy remains unchanged and must be checked against a future actual graph.

## Existing sources and the next integration boundary

The two unchanged providers are source188 `task_accounting_leaf.hepta` and source198 revision2 `task_group_accounting.hepta`. Their exact source and ABI identities appear in `compatibility/task-accounting-owned-group-abi.json`. The source221 producer audit binds its findings to integration214 commit `e6f925e0efab844084e819a9f818eaf02622f811`, tree `b843fe0bffaaa67ef8768c40bb0c96a64dc1918d`.

That audit found concrete task, ready-set, owner-CAS and dispatch components, but the inspected graph did not establish a trusted producer of leaf188 events or a coherent group collection. Its generation fields describe separate domains. The fixture's progress iterations and departure counter are not nanosecond task accounting observations. This module therefore accepts explicit ordinary data and never converts scheduler status or a fixture counter into an authenticated accounting event.

Primary provider sources at the audited commit:

- [Leaf reducer and lifecycle](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6f925e0efab844084e819a9f818eaf02622f811/src/task_accounting_leaf.hepta)
- [Complete supplied-group collection](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6f925e0efab844084e819a9f818eaf02622f811/src/task_group_accounting.hepta)
- [Terminal dispatch and EOI result](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6f925e0efab844084e819a9f818eaf02622f811/src/x86_native_terminal_dispatch.hepta)

Only three existing functions are imported: leaf initialization, leaf apply and group snapshot. Their arithmetic and record validation are reused. No privileged scheduler, usercopy, default router, exec or compiler-policy source is changed.

## Interfaces

All results are complete u64 bit patterns. Each export has exactly three typed-buffer arguments, consuming six SysV argument words.

| Export | First root | Owner root | Work root |
| --- | --- | --- | --- |
| `native_task_accounting_owned_group_init` | config96, read | owner384, mutable | work776, mutable |
| `native_task_accounting_owned_group_apply` | request160, read | owner384, mutable | work776, mutable |
| `native_task_accounting_owned_group_collect` | query64, read | owner384, read | work776, mutable |

All roots must be live, fully allocated, stable, ordinary, exact-sized and pairwise disjoint for the complete call. Read roots remain immutable. Mutable roots are held exclusively, including against interrupt or reentrant observers. No root pointer is retained.

Record checks are not pointer-accessibility or physical-ownership checks. The contract applies to normal returns and gives no fault recovery, exception rollback, atomic multiword publication, memory barrier or concurrent-reader guarantee.

## Owner384: identities stored once

The owner holds an unchanged group descriptor followed by two unchanged leaf records.

| Range | Contents |
| --- | --- |
| 0..64 | descriptor64 |
| 64..224 | leader leaf160 |
| 224..384 | worker leaf160 |

The descriptor's eight u64 words are version1, TGID, group incarnation, page shift, I/O flag, CPU mode, count2 and reserved0. The leader TID equals TGID. The worker TID differs. TID/TGID values are in 1..2^31-1; all incarnations are nonzero. Each leaf's group identity and configuration must match the descriptor.

The leaf format remains source188: version, phase, TID, task incarnation, TGID, group incarnation, last sequence, page shift, I/O flag, CPU mode, then ten numeric words. The numeric words are user ns, system ns, total runtime ns, maximum RSS pages, minor faults, major faults, read bytes, write bytes, voluntary switches and involuntary switches.

Descriptor bytes and leaf identities/configuration never change after initialization. On apply success, only the selected leaf's ten counters, phase and sequence are written. The entire descriptor, other leaf and selected leaf's immutable fields stay byte-identical.

### Fixed membership and generation

There are always exactly two registered members. The logical membership generation is implicitly1. It is compared as a complete u64 request token and has no duplicated stored word. Sealing does not alter membership, so it does not advance the generation.

This token is not allocation, PID-reuse or identity-issuance authority. Group incarnation and task incarnations are supplied externally. The protocol does not prove that a seed is globally fresh. It provides no member addition, removal, slot reuse, reset or replacement operation.

### Sequence reserve and sealing

Each member has its own sequence; there is no global sequence-sum counter. Initialization sets both sequences to0 and both phases to LIVE1.

ADD increments exactly the selected leaf's sequence and keeps it LIVE. ADD_AND_SEAL increments that sequence and changes it to SEALED2. Every event identity and the next sequence are derived from stored owner bytes, after all checks. A request supplies expected current identity/sequence tags and numeric amounts; it does not nominate new event identities.

The coordinator reserves the final sequence number for sealing:

| Selected state and request | Result |
| --- | --- |
| LIVE with sequence below MAX-1, matching ADD | Apply and advance |
| LIVE at MAX-1, matching ADD | EXHAUSTED; preserve public records |
| LIVE at MAX-1, matching ADD_AND_SEAL | Seal at MAX |
| LIVE already at MAX | INVALID owner representation |
| SEALED with matching tags | CLOSED |
| Canonical owner with stale expected tags | STALE, before phase classification |

MAX is 2^64-1. A LIVE record at MAX is allowed by the broader standalone leaf provider, but is invalid in this narrower coordinator profile because the final sequence has not been reserved. A successful seal never wraps. Sealed leaves accept no subsequent update and remain in every collection exactly once.

SEALED describes closure of a supplied event stream. It does not establish that a kernel task has died. DEAD/REAPED states, parent transfer, actual resource release and Linux wait/reap accounting are not implemented. In particular, sealing never discards a member's accumulated contribution.

## Work776 and publication

| Range | Purpose |
| --- | --- |
| 0..128 | Public current40 + raw88 collection |
| 128..512 | Private staged owner384 |
| 512..648 | Private event136; first64 bytes reused for an init config |
| 648..776 | Private complete-group validation result128 |

The public prefix is preserved on every normal nonzero return. Init and apply also preserve this prefix on success. Only a successful collect replaces it. All normal failures preserve the full owner.

Private work may change on a refusal. In particular, the complete source198 check runs before expected-tag, phase and reserve-capacity decisions. It may write private648..776 before returning STALE, CLOSED or EXHAUSTED later in the coordinator. That private result is never itself a public completion record.

An apply operation's private group result is the pre-event aggregate. A later collect computes the current aggregate; callers must not treat the private precheck as a post-event result.

Initialization copies owner payload first and version0 last. Apply copies only selected counters80..160, then phase8..16, then sequence48..56 last. Collect copies public bytes8..128, including raw version40, before current version0. These source-order constraints apply under exclusive ownership and are not a seqlock or concurrent publication protocol.

## Config96

The twelve u64 words are version1, TGID, group incarnation, page shift, I/O flag, CPU mode, leader task incarnation, worker TID, worker task incarnation and three reserved zeros. Page shift is10..63; I/O and CPU mode are exactly0 or1.

After exact shapes and valid configuration, the constructor checks every byte of owner384. Any nonzero byte returns CLOSED. A bounded byte loop performs this test; another bounded loop clears only the private staged owner.

The leader and worker are created by two real source188 init calls using disjoint private config64 and leaf160 views. Their returned u64 values must each equal zero. A real source198 snapshot then validates the complete staged descriptor/pair into private128 and must also return full-u64 zero. Only then is the owner published. No existing owner is repaired or reinitialized.

## Request160

The first ten words are version1, operation, expected TGID, expected group incarnation, expected generation, member index, expected TID, expected task incarnation, expected current sequence and reserved0. Operation is ADD0 or ADD_AND_SEAL1; member index is0 or1.

The last ten words are user-ns delta, system-ns delta, runtime-ns delta, absolute RSS high-water observation, minor-fault delta, major-fault delta, read-byte delta, write-byte delta, voluntary-switch delta and involuntary-switch delta.

Handle domains have an explicit refusal policy. Expected TID/TGID outside1..2^31-1 and a zero task/group incarnation are INVALID. Valid-domain but unequal identity tags are STALE. Expected generation is a representable u64 token: only1 matches;0,2 or a high-word mismatch are STALE. Expected current sequence is also any u64 token and must match exactly.

Apply checks, in order:

1. Exact roots and request domains/reserved words.
2. Fixed owner count and leader/worker structure.
3. The existing provider's complete two-leaf canonical/group check into private128, and its actual full-u64 zero result.
4. The additional LIVE sequence-reserve invariant on both leaves.
5. Every expected group/generation/selected identity/sequence tag.
6. LIVE phase, then ADD's remaining sequence capacity.
7. Private full-owner staging and construction of an exact event136.
8. Actual source188 apply on the staged selected leaf, with a full-u64 zero gate.
9. Selected counters, phase, then sequence publication.

Thus request-domain and owner-canonical failures precede STALE; STALE precedes CLOSED; CLOSED precedes EXHAUSTED. A matching SEALED record at MAX is CLOSED, while an old expected sequence remains STALE.

The request's identity tags are checks only. The event's four identities and next sequence all come from the selected stored leaf. Replaying an old expected sequence is refused after a successful commit. Resubmitting the same numbers under a newly matching sequence is a new logical request and is not proof of a newly observed physical event.

## Query64 and complete collection

The query words are version1, expected TGID, expected group incarnation, expected generation, expected leader sequence, expected worker sequence and two reserved zeros.

Collection uses both original leaf ranges, including every SEALED member. It does not use a runnable bitmap or filter by lifecycle phase. The fixed structure and full provider canonical check precede reserve/tag checks. The provider computes private current40 + raw88, and a normal zero plus matching tags authorizes publication of all128 public bytes. The owner is read-only throughout.

This is a coherent synchronous collection under immutable ordinary-record custody. It is not a concurrent task-list snapshot, scheduler lock, IRQ protocol or kernel membership source.

## Numeric rules stay with the providers

Source188 accumulates user/system/runtime ns and six other counters using low64 unsigned addition; RSS uses unsigned maximum. Disabled I/O keeps both byte counters zero. Input fields are supplied observations or deltas in their documented units; the module samples no clock, task, memory manager or device.

Source198 sums the completed leaf values and uses maximum RSS. It converts each task's accumulated bytes to512-byte blocks before summing those block counts. Two256-byte events for one task yield one block; two tasks with256 bytes each yield zero blocks. The raw88 result is not normalized again as sample96. Nanoseconds remain unrounded, including values below one microsecond.

A future adjusted-CPU or formatted-rusage consumer must bind its previous24 state to the same group lifetime. That state is deliberately not stored or guessed here.

## Return values and provider limits

The internal status values are0, u64(-22) INVALID, u64(-11) STALE, u64(-114) CLOSED and u64(-75) EXHAUSTED. They describe this record API and do not establish Linux syscall errno behavior. Every imported function's complete u64 result is checked; a nonzero provider result is propagated unchanged before public commit.

With the pinned providers and valid constructed private inputs, some later provider refusals are unreachable from ordinary data. Their source gates are still present. Source review and whole-text binding must not be reported as observed native execution of an unreachable refusal branch.

## EOI failure and remaining producer work

The audited terminal-dispatch status71 can occur after owner/frame commit when EOI fails. A future adapter must retain the committed fact and follow the dispatcher's actual failure protocol. A nonzero final status cannot be treated as evidence that nothing changed, rolled back or may be safely replayed.

No dispatch status is accepted as an event source by this module. A trusted producer still requires authoritative task/group lifetimes, current-slot mapping, event ownership, measured time with explicit attribution/units, resource observations, serialized coherent membership, actual task death and reaping rules. Those gaps keep the full-Linux goal on HOLD.

## Source-only authoring and model use

The five candidate files are the HIA source, ABI, deterministic author, independent oracle and this document. The author imports only the pinned text-emitter helper. The oracle imports the exact existing leaf/group arithmetic-model definitions and never calls their old self-tests. It does not import a source author or interpret HIA.

Example source-only commands, using repository-relative paths:

```sh
python3 tools/author_task_accounting_owned_group.py --check src/task_accounting_owned_group.hepta
python3 tests/task_accounting_owned_group_oracle.py --report /tmp/owned-group-model.json
```

The oracle compares full owner/work bytes against independent expectations and whole-history bigint folds. It exercises initialization/blankness, identity domains, full-width stale tags, sequence exhaustion, one-time sealing, numeric wrap/RSS, disabled I/O, complete cohort retention, per-task block conversion and continuous reuse of prior model bytes. Wrong record lengths and seeded boundary predecessors are explicitly model-only; neither is a native pointer or physical-lifecycle test.

Python -O and -OO are rejected before project model/author imports so assertion removal cannot silently weaken the pinned dependency models. Actual source and model reports keep their own input identities and raw stdout/stderr. HIA compilation, actual object/ABI/relocation/text/stack verification and ordinary owned-buffer host execution remain separate future gates.


## Source revision2: literal sibling loans

Revision2 preserves the complete external contract above, all record layouts,
status precedence, arithmetic, provider identities and oracle bytes. Its only
algorithm-source change is in the staging part of `apply`: the already validated
slot branches to `apply_leader` or `apply_worker` before the leaf-provider call.
Each block creates the event read loan at work[512:648] and its selected leaf
mutable loan at work[192:352] or work[352:512] from explicit `usize` literals.
Both loans end in the same block before the full-u64 zero gate. The original
commit path remains unchanged up to SSA names: counters, phase, then sequence.

The first actual build234 attempt on revision1 returned2 during its first caller
compile and produced no caller ELF or completed caller source pair. The original
revision1 sources, source-only reports, publication236 and build234 failure are
retained as history. The fixed disjoint backend proves overlapping-parent sibling
loans from literal offset/length records; the revision1 selected offset used a
`select` followed by `int.cast` and did not supply that proof. Revision2 expresses
constant ranges without changing the compiler, profile, lock inputs or policy.
The dynamic source/destination offsets in the later copy remain unchanged: those
loans have different parent roots and are not the same-parent proof issue.

Actual revision2 source checks comprise deterministic author text generation and
checking, and targeted byte/AST/CFG/loan checks. The other20 author definitions
have identical ASTs and the other10 HIA functions are byte-identical. The old
956-case independent-model evidence remains historical revision1 evidence:155
successes,801 refusals and8 full-byte histories. The oracle is byte-identical,
and no model or old provider self-test is rerun for this source-only revision.
That history is not a new revision2 execution or proof of compiler acceptance.

There are now7 external source call sites:2 leaf-init,2 mutually exclusive
leaf-apply and3 group-snapshot sites, with39 source loan sites. Only one
leaf-apply branch can execute per successful staging path. Imports3 and caller
exports3 are unchanged. The future graph expectations are3 objects,10 complete
ABI records,7 defined exports,7 external rel32 relocations and3296 metadata
bytes. Every graph figure, whole text and required stack still requires a new
actual build; the65,536-byte stack gate remains unchanged. This revision has no
new compiler, HIA/native subject, guest or CI execution. Full Linux remains HOLD.
