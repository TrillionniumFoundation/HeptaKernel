> Current publication status: model attempt03 verified 191 cases with an independent saved-data review. The actual four-object build passed with 14 ABI records, 9 exports, 9 external relocations and a maximum standalone stack requirement of 56,464 / 65,536 bytes. The [complete build evidence](../validation/task-accounting-supplied-interval-build245-complete-291/README.md) and the [completed ordinary native host campaign with independent original-evidence review](../validation/task-accounting-supplied-interval-host286-293/README.md) are published. The native campaign verified 163 calls: 51 successes and 112 expected ordinary refusals; all 112 refusals preserved the complete public owner480. Five histories reused owner/work storage without refresh. The independent reviewer checked all 163 original records and complete archives without rerunning the subject. Trusted clock/scheduler/identity/lifecycle producers and full Linux acceptance remain OPEN/HOLD. Historical pre-model and pending-build wording below is retained as a frozen source snapshot.

# Supplied nanosecond intervals for a fixed two-member owner

This ordinary-buffer component turns one supplied interval into one accounting
event for the member and class that owned that interval. It adds clock-domain,
epoch, symbolic CPU, slot mapping, monotonic stamp and interval-token checks to
the fixed two-member accounting owner. All public accounting state and these
new tags live in one 480-byte owner, so a normal provider refusal cannot commit
one public owner while leaving a second public owner behind.

It does not acquire time or task identity. The caller supplies the nanosecond
scale, class boundaries, scheduler slot/token and lifetime assertions. The unit
tag and comparisons check consistency; they cannot authenticate those inputs.
There is no trusted clock, current-task issuer, IRQ accounting hook, scheduler
integration, syscall route or user copyout in this module.

This is an unexecuted source/model draft over source229 **freeze02**. The new
author has only emitted HIA text. The independent model has not been run: its
source and case scope require a separate review. No new HIA compiler, native,
guest or CI result is claimed, and the 65,536-byte stack gate is unchanged.

## Sources and boundaries

The source245 binding manifest retains the exact revised229 five-source freeze,
the unchanged coordinator/leaf/group model bytes and the completed clock/identity
audit. The229 revision2 changes only selected-leaf borrowing to constant ranges;
its arithmetic and external contract are unchanged. That source-only fix does
not erase the original234 first caller compile failure or imply that a future
adapter graph already compiles.

The passive clock audit found the existing
[PIT elapsed-count helper](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6f925e0efab844084e819a9f818eaf02622f811/src/net_e1000_pit_clock.hepta)
and scheduler owner tokens. The completed-PIT-epoch lower bound is not a
continuous task nanosecond clock. This adapter never converts those counts to
nanoseconds or uses a fixture counter as time. The audit also records that
[terminal dispatch](https://github.com/TrillionniumFoundation/HeptaKernel/blob/e6f925e0efab844084e819a9f818eaf02622f811/src/x86_native_terminal_dispatch.hepta)
may commit its owner operation before an EOI failure. That ordering motivates
the explicit already-committed rule below; no terminal function is imported.

Only two existing coordinator functions are imported: initialization and ADD
application. Their source and ABI are unchanged. Collection remains available
through the existing229 function during a separate exclusive read interval over
the embedded384 owner; this adapter does not add a collection API.

## Exact buffers

Both exports take three buffers, or six SysV register words, and return a full
`u64` status. Effects are read, write and trap.

| Export | Read input | Mutable owner | Mutable private work |
|---|---:|---:|---:|
| `native_task_accounting_supplied_interval_init` | config192 | 480 | 1416 |
| `native_task_accounting_supplied_interval_advance` | request160 | 480 | 1416 |

All three roots must be live, correctly sized, mutually disjoint ordinary
allocations. The caller holds exclusive owner/work custody throughout the call.
Every word in the records is little-endian `u64`; no pointer is stored in them.
The whole work1416 is private. Even the nested229 logical public128 belongs to
this outer private workspace.

| Owner range | Meaning |
|---|---|
| `[0,96)` | supplied-clock and interval header |
| `[96,160)` | unchanged229 group descriptor64 |
| `[160,320)` | unchanged229 leader leaf160 |
| `[320,480)` | unchanged229 worker leaf160 |

| Work range | Meaning |
|---|---|
| `[0,480)` | complete staged outer owner |
| `[480,640)` | derived original229 ADD request160 |
| `[640,1416)` | original229 private work776 |

The selected leaf, event and nested work loans are all literal ranges. Loans
end in their defining blocks before the complete-u64 provider-result gate.
Internal preflight/staging helpers return before the external provider call;
the eventual stack still needs actual measurement in a new graph.

## Header and fixed lifetime mapping

| Offset | Field | Rule |
|---:|---|---|
| 0 | version | exactly1 |
| 8 | clock domain | nonzero, immutable supplied tag |
| 16 | clock epoch | nonzero, immutable supplied tag |
| 24 | CPU tag | arbitrary immutable `u64` |
| 32 | leader slot tag | arbitrary immutable `u64` |
| 40 | worker slot tag | arbitrary immutable `u64`, distinct from leader |
| 48 | current member | 0 leader, 1 worker |
| 56 | current scheduler owner token | arbitrary `u64` |
| 64 | current class | 0 USER, 1 SYSTEM |
| 72 | last supplied nanosecond stamp | unsigned, nondecreasing |
| 80 | last interval token | nonwrapping; sum of the two leaf sequences |
| 88 | unit | exactly1, `SUPPLIED_NANOSECONDS` |

Config192 contains this header followed by the unchanged229 config96. Its
interval token must be0. The embedded config binds the fixed TGID, group
incarnation, leader and worker lifetimes, page shift, I/O configuration and CPU
mode. There is no slot reuse, incarnation issuance, migration or membership
edit. Both leaves remain LIVE; sealing, death, reaping and parent transfer are
outside this adapter.

The constructor requires all480 public owner bytes to be zero. It validates
outer config fields and checks zero custody before entering the inner provider.
Thus an outer bad header returns INVALID first, while an occupied owner returns
CLOSED before an inner config error that was never checked. It clears only the
private staged480, copies the outer header and calls real229 initialization on
the staged embedded384. Complete provider zero permits publication of owner
bytes8..480 followed by outer version0..8. Any normal nonzero leaves all public
owner bytes unchanged; staged private data may already differ.

## Interval request and precedence

The request160 has twenty words in this order:

1. version1;
2. expected clock domain;
3. expected clock epoch;
4. expected CPU tag;
5. expected last interval token;
6. expected starting stamp;
7. expected current scheduler slot tag;
8. expected current scheduler owner token;
9. expected current class;
10. expected TGID;
11. expected group incarnation;
12. expected current TID;
13. expected current task incarnation;
14. end stamp;
15. next scheduler slot tag;
16. next scheduler owner token;
17. next class;
18. expected membership generation;
19. expected current leaf sequence;
20. unit1.

The two PIDs must fit1..2^31−1 and both incarnation assertions must be nonzero.
Generation is an expected value: the unchanged229 provider accepts only its
implicit1. All expected tags and returned statuses are compared at full64 bits.

The order of rejection is part of the contract:

| Stage | Check and result |
|---|---|
| 1 | Exact shapes, request domains and end>=expected start; otherwise INVALID |
| 2 | Outer header, both LIVE phases, nonoverflowing leaf-sequence sum equal to interval token; otherwise INVALID |
| 3 | Expected outer clock/epoch/CPU/token/stamp/current slot/current owner token/class; mismatch STALE |
| 4 | Next slot maps to one of two fixed members; staying retains the same owner token, switching requires a strictly greater token; otherwise INVALID |
| 5 | Interval token has room; MAX returns EXHAUSTED |
| 6 | Construct private stage/request and enter actual229; only now do complete inner canonical and expected-lifetime checks run |
| 7 | Complete provider return must be0 to publish; every other full-u64 value propagates unchanged |

Stage2 is deliberately a local check, not complete229 validation. An outer
STALE, INVALID or tokenMAX EXHAUSTED can take precedence over corrupt embedded
data in a provider that was never reached. After provider entry,229 checks its
canonical owner before its expected handle, so a reached canonical failure can
precede an inner stale assertion. The model inventory includes these combined
errors and does not claim every refusal validated all embedded data.

## Charging and publication

Once the outer assertions hold, `elapsed = end − stored_start` is an exact
unsigned difference. Charge the **old** stored member and **old** stored class:

| Old class | utime delta | stime delta | runtime delta |
|---|---:|---:|---:|
| USER | elapsed | 0 | elapsed |
| SYSTEM | 0 | elapsed | elapsed |

The seven remaining229 amounts are0: RSS observation, minflt, majflt, read bytes,
write bytes, voluntary and involuntary context switches. The underlying leaf
keeps its existing low64-bit CPU arithmetic; this adapter performs no adjustment,
tick conversion or microsecond rounding. It does not become an I/O, RSS, page
fault or context-switch producer by preserving those counters.

For example, start with leader/USER at stamp100. A request ending107 and selecting
worker/SYSTEM for the following interval adds7ns to the leader's user/runtime
counters. The following request ending112 adds5ns to the worker's system/runtime
counters. The next owner/class never receives the preceding interval.

The original229 request uses the stored selected member and caller's expected
lifetime assertions. The real229 provider derives its actual event IDs and next
leaf sequence from its own stored leaf. Private provider consumption is not
public commitment. Only a full-u64 provider zero lets the adapter update the
staged next member/owner-token/class/stamp and increment the interval token.

Publication copies the embedded384 first, header48..80 next, and interval token
80..88 **last**. Immutable header fields are untouched. This is an order under
exclusive ownership, not concurrent atomicity, memory-fault rollback or IRQ
synchronization. The complete public480 remains byte-identical on every normal
nonzero return, while private1416 may have changed.

Equal stamps are permitted and consume a new interval token and leaf sequence.
That includes stampMAX→MAX when sequence capacity remains. A scheduler owner
tokenMAX may continue on the same slot with the identical token. It cannot
switch because no strictly larger `u64` exists. Interval-tokenMAX never wraps.
The inner229 final sequence reservation is preserved and can independently
reject ADD before the outer token is exhausted.

## EOI and retry

The adapter never calls EOI. If it returned0 and a later external terminal stage
reports EOI71, the interval is already committed. The caller must retain the new
owner/token and must not replay the old interval. An unchanged old request is
STALE after commitment, including zero-duration intervals.

A synthetic provider return71 after private consumption is a different model
case: that nonzero must prevent outer publication. The same applies to nonzero
values with only high32 bits set. The oracle labels these as controlled
**pure-model** cases. They are not observed229 provider behavior, native calls,
real EOI events or an altered production provider.

## Pending independent model campaign

The new oracle implements outer transitions independently and imports only
hash-pinned229/188/198 model definitions. It imports no author or HIA interpreter
and never invokes their old self-tests. Its planned cases cover constructor
custody, both members/classes/modes, full-width tags, inner and outer staleness,
monotonic and MAX stamps, zero-duration replay, token exhaustion and reservation,
CPU wrap, unchanged non-CPU counters, combined-error precedence and continuous
owner/work recovery after private refusal. Complete input/owner/work before and
after bytes are retained for every returned model case before its assertions.

Controlled provider nonzero cases first let the pinned coordinator model consume
its private leaf, then substitute an explicitly synthetic nonzero status. Their
public owner/stamp/token must stay unchanged. A corrected call reuses the same
complete owner and work bytes without resetting the private workspace. Separate
synthetic predecessor records reach numerical boundaries without claiming a
trusted lifetime issuer or an actual long-running event history.

Wrong-length cases are Python byte-data models only. Future native work is
limited to exact, fully allocated ordinary disjoint roots. There are no null,
protected, invalid-address, alias, permission or fault controls here. The model
also distinguishes already-committed state followed by a synthetic EOI71
observation from an injected provider refusal.

The campaign has not been executed. Counts will come from its actual report,
including any partial failure; no planned count is an actual result. A later
model run, HIA build, object/ABI/text/stack verification and ordinary native
campaign are separate gates. Full Linux remains HOLD until the real producer,
clock, identity and lifecycle integration gaps are closed.
