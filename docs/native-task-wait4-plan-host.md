# Native raw wait4 planner: normal host qualification

This campaign qualifies the ordinary HIA raw-parameter entry and its composition
with the existing complete terminal/wait owner. It does not connect a default
kernel syscall route, create or terminate an operating-system task, implement a
scheduler, or perform status/rusage copyout. Logical terminal-publish requests
are externally authenticated event fixtures; scalar values do not prove physical
resource termination.

Production source `src/task_wait4_plan.hepta` has SHA-256
`33b4038fd566b8e9ea2111796ee91c4f508b553cdfc3ba7f62248ad6c9150efa`.
See [the source contract](native-task-wait4-plan.md). The wait4 source and released
compiler locks remain unchanged. The complete `task_terminal_wait` provider now
has five exports, retaining the four original public function bodies and adding
readonly observation. Its source, ABI, object and text identities are pinned to
the separately qualified five-export owner; the old complete-object identity is
not reused.

## Subject and graph

The new export takes `readbuf raw64, readbuf ledger128, mutbuf workspace352`.
The actual raw request carries full 64-bit PID and options words. HIA takes
only their low 32 bits, applies pinned Linux error precedence, checks the narrower
component scope, writes the canonical request at workspace `[0,64)`, and calls
the original plan export on `[64,352)`.

The production link contains two objects, seven ordinary ABI records, and one
external relocation under the unchanged capacity-24 native gate. The qualified
provider contributes five exports and 37,143 bytes of complete text. Its raw
object SHA-256 is
`3a8933a52a6461baacc6491c817dedf38046f028b6ec2e807910d5fe5bab5e19`,
and its complete text SHA-256 is
`030c321b4d369315feaad3609b8c441c973ea05f35f8dad75a54e174c8a0af28`.
These pins come from owner native report Git blob
`92435f4e0b9421c14bd4939d246c3590dd37d32e`; that owner report does not qualify
the new wait4 composition.
The complete metadata sections are bound in explicit caller/provider order:
2,304 bytes, with record counts [2, 5] and no extra padding. Every HIA source control uses that same
complete original provider and two-object gate.

Both sources compile twice with an empty PATH using the released disjoint
compiler. Their complete outputs are saved. Final complete text is bound to the
raw objects and reread while loaded. All six export graphs are measured against
the unchanged 65,536-byte reservation and `3 * (export_bound + 8) + 4096` policy.
This standalone proof does not replace a future whole syscall-stack proof.

## Designed entry inventory

| Entry population | Native entries |
|---|---:|
| Ordinary parameters, graphs, identities, shapes, allocation histories | 1,091 |
| Fixed PC/Q35 reference histories | 896 |
| Original caller control witnesses | 32 |
| Separately compiled bounded HIA source controls | 32 |
| Original HIA caller with a bounded C import observer | 46 |
| Total | 2,097 |

The qualified original graph receives 2,019 entries: 1,507 new raw-planner entries plus
512 direct original-owner entries, comprising 128 logical terminal publications
and 384 logical consumptions. The source controls receive 32 new-caller entries;
the C-observer link receives 46. Thus the new export receives 1,585 entries
across three explicitly distinguished links. Nested original provider entries
are attributed to the sealed direct-call graph as admitted entries; no import
observer runs inside the original HIA provider. The added observe export is
preserved in the complete provider but is not called by this wait4 campaign.

The C fixture observes 32 admitted imports: exact six ABI words, full canonical
request, ledger, and pre-import 288-byte plan, including READY already cleared.
It writes a distinctive complete plan on both zero and nonzero returns. Eight
full-width statuses include high 32-bit and high 63-bit values. Fourteen other
calls observe no import on raw or shape refusal. Its 46 configuration calls are
separate fixture setup. This link has transport-observation credit, no original
provider or ordinary prelink qualification credit.

The 32 source controls change shape constants, low-32 masks, error precedence,
component scope, full-width identities, canonical fields, READY invalidation,
and status forwarding. Each must compile, return normally on allocated roots,
and differ from the independent full-root oracle. No compiled or loaded machine
instruction is modified.

## Error and lifetime boundaries

Every declared extent is fully allocated, including short, long, and zero
declared shapes. Allocation tails and 64-byte guards on both sides are compared.
There are no inaccessible pages, invalid-pointer probes, deliberate faults, or
signal-based observations.

Python arithmetic supplies the independent expected result. Actual subject
inputs retain their raw words. Illegal options precede signed-32 INT_MIN,
including requests violating both. Epoch, parent identity, and incarnation
remain full-width. WEXITED/WNOWAIT are Linux-invalid wait4 options; valid Linux
flags and process-group selectors outside this component return component
scope refusal, not a claim about Linux's errno for those inputs.

Shape and raw preflight refusal preserve the complete old workspace, including
a previous READY plan. A nonzero current call grants that retained plan no new
authorization. Once preflight succeeds, the caller clears READY and writes
the canonical request before the import. Original-provider refusal retains
that new request and cleared READY plus the remaining old plan bytes. Complete
partial state is compared; rollback is not claimed.

LIVE with options zero produces a PENDING plan, not an observed blocking syscall
return. Planned -ECHILD resides inside a successful plan and differs from a
nonzero component status. Original epoch exhaustion semantics remain: a publish
at MAX-1 can leave a WAITABLE event at MAX whose consumption refuses overflow.

Sixteen ordinary six-call histories and 128 fixed histories reuse actual roots
without resetting payloads. Their 1,952 allocation reuses check both the same
addresses and the previous call's complete actual terminal bytes.

## Fixed Linux comparison

The consumer rereads reference commit
`7ee82a9b39053e8ec4dc35565d805028d395d4d1`: complete report, 36 archive members,
artifact inventory, included source snapshots, and original pure decoder.
It does not rerun Linux, QEMU, the collector, or the old 5,678-entry owner campaign.

The comparison uses 64 PC and 64 Q35 cases from pinned Linux 7.3.4 at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Linux-host 6.18 records remain in
custody but are excluded. Recorded external distribution identities are retained;
their bytes are not newly remeasured and their programs are not executed here.

Each fixed case executes seven native entries: raw NOEVENT plan, original
no-event consume, logical terminal publish, raw REAP plan, original reap consume,
raw repeated-ECHILD plan, and original non-consuming consume. Raw PID is
reconstructed from the pinned collector's ANY/exact selection; options preserve
the original high bits. Python never normalizes the subject request. The 384
native canonical requests and complete plans are checked directly against 128
fixed observations. There is no host status-buffer projection or simulated
copyout.

## Saved evidence and scope

Before each subject call, the harness saves full guarded roots, actual addresses,
six arguments, library identity, and attempt journal. After normal return it
saves all actual bytes and status before oracle assertions. Binary roots,
trace/attempt journals, reference comparisons, source snapshots, all control
compile/link outputs, and C-observer artifacts are retained.

Independent saved-data replay reconstructs the seeded inventory, verifies every
before/after byte and guard, all allocation reuse, and reference plans, adding
zero native entries. `verify_saved` also rereads source inputs, released compiler
identities, the original report and objects, every two-object gate, full texts
and stack bounds, the C fixture's exact caller binding, and fixed Linux evidence.

`--prepare-only` performs pure preparation and reference decoding with zero
compiler, subject, guest, or Linux execution. It reports PREPARED. Host PASS
requires all 2,097 real entries and complete replay. The dedicated workflow
reproduces five unchanged compiler profiles, builds the subject, runs all calls,
repeats saved-data verification, and requires exact HEAD plus clean tracked and
untracked source state.

Fresh qualification of the wait4 composition with the five-export owner remains
required for this source revision. Earlier four-export results remain attributed
to their exact source and raw receipts; the separately qualified owner does not
supply a new caller result. Even an ordinary PASS grants no default
wait4 route, actual scheduling, block wakeup, physical termination, signals,
group waits, waitid, resource reclamation, concurrent atomic publication, or
user copyout qualification.
