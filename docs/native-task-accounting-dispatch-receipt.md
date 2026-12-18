# Native dispatch receipt accounting

> Actual qualification: build295 verified the five-object graph, all 13 exports, 20 ABI records, 12 external relocations and the 61,840-byte stack policy requirement within the fixed 65,536-byte capacity. Host296 then completed 164 actual entries: 51 successful and 113 expected nonzero returns, with all full records and continuous histories verified. Saved verification loaded no subject library and made no subject calls. See the [complete build evidence](../validation/task-accounting-dispatch-receipt-build295/README.md) and [complete native host evidence](../validation/task-accounting-dispatch-receipt-host296/README.md). Actual scheduler, clock, lifetime and syscall integration remain open.

This HIA component keeps a captured accounting interval, a supplied scheduler
decision, and its public accounting commit in one record. It supports exact
replay without charging the same interval twice. A later supplied EOI result
can enrich the receipt after accounting has already committed.

Deterministic author generation, independent HIA semantic review, the
185-case abstract reference campaign, the five-object native build and the
164-entry ordinary native campaign have completed with separate original
records. Native expectations use the later 164-record composed campaign with
the unchanged 245 models. The earlier abstract campaign used declared provider
reply fixtures; its private after-scratch is not used as a native expectation.
Full Linux acceptance remains **HOLD**.

## Why capture and accounting are separate

The pinned terminal dispatcher first obtains raw scheduler status 0 (switch)
or 64 (stay), then acknowledges the interrupt. A nonzero acknowledgement changes
the final terminal status to 71, so that final value alone cannot identify the
accepted scheduling decision. The receipt records the supplied raw decision
separately from supplied EOI metadata and from the accounting commit.

The wrapper calls only the unchanged supplied-interval initializer and advance
functions. It does not call the scheduler, EOI routine, clock source, identity
issuer, syscall router or user-copy code. A producer must still bind actual
events and authentic clock/lifetime data to these records.

The exact layout and precedence are in
[phase contract revision4](native-task-accounting-dispatch-receipt-phase-contract-v4.md).
The source-backed packed-word boundary applies to both switch and stay.
Configuration and an already committed owner may still contain a final packed
word whose value cannot begin another accepted transition.

## Entries and ownership

All inputs and mutable roots are complete, live, mutually disjoint ordinary
buffers. The caller holds exclusive custody throughout an entry. Every word is
little-endian u64. Each export takes a read buffer and two mutable buffers,
uses six register words, and returns an entire u64 status.

| Export suffix | Input | Public record | Private work |
| --- | ---: | ---: | ---: |
| init | 256 | 800 | 2216 |
| capture | 224 | 800 | 2216 |
| observe | 112 | 800 | 2216 |
| account | 64 | 800 | 2216 |

The full names begin with `native_task_accounting_dispatch_receipt_`.

Public800 contains the protocol header at [0,160), retained interval request
at [160,320), and committed interval owner at [320,800). Private2216 contains a
staged public record at [0,800) and the unchanged 245 private scratch at
[800,2216).

The account call uses three simultaneous sibling views in private work:
read [160,320), mutable [320,800), mutable [800,2216). Their offsets and lengths
are literal usize constants. All provider loans end before a complete-u64
status comparison or any public publication.

## State transitions

| Current state | Operation | Accepted result |
| --- | --- | --- |
| All-zero target | init | IDLE with zero capture/event cursors |
| IDLE or ACCOUNTED | Fresh capture | CAPTURED; committed owner unchanged |
| CAPTURED | Consistent raw decision receipt | PENDING |
| PENDING | account, provider returns complete zero | ACCOUNTED with one public event |
| PENDING or ACCOUNTED | Previously unseen EOI result | Same phase, four metadata words enriched |
| Retained capture or committed receipt | Exact replay | Zero with no public/private write or provider call |

Capture runs an interval preflight against the private staged owner. On zero it
restores the original committed owner in that stage before retaining the new
request. It publishes only the request and capture header. The preflight's
prospective accounting owner never becomes public.

Account stages the retained request and committed owner, then calls the
unchanged interval advance function. An ordinary nonzero result preserves all
800 public bytes. Complete zero publishes the updated owner, event token and
end stamp, then the ACCOUNTED phase. Exact account replay returns zero without
another provider call or public event.

Observe never writes any work byte. The first accepted observation writes the
receipt metadata and PENDING phase. Later EOI enrichment changes only public
word offsets 104, 112, 120 and 128. It preserves the accounting phase and owner.
A different already observed EOI result, or a regression to unseen, is stale.

Version-last and phase-last publication are single-owner source-order rules.
They do not establish concurrent, crash, exception or fault atomicity.

## Replay and numeric boundaries

Capture replay compares the previous ordinal with retained last minus 1, after
checking that last is nonzero. It does not calculate a potentially overflowing
previous plus 1. Exact replay remains possible when the retained ordinal is
u64 maximum. Fresh unresolved capture is BUSY before exhaustion checks.

The public event token is the nonoverflowing sum of the two leaf sequences.
An accounted record must match the exact retained post-token, stamp, class,
packed word, selected slot and OLD leaf's post-sequence. Manually advancing the
owner while preserving an old receipt is invalid in this version.

Both accepted packed32 decisions require before < 18446744073709551584.
Switch advances the packed generation by 32 and selects the next low-five-bit
slot; stay preserves the entire packed word. A valid switch can produce a final
after-word of u64 maximum. That accounted state and its exact replays remain
valid, while a new transition from that owner fails the boundary check.

The terminal's separate ready-word admission conditions are not represented by
this receipt. Passing its numeric checks does not authenticate a real scheduler
decision or establish all conditions under which the terminal can produce one.

CPU counters retain the underlying low 64-bit arithmetic. Timestamps, identity
labels, capture ordinals, event cursors and leaf sequences do not wrap. Equal
stamps, including maximum-to-maximum, still consume one event when capacity
remains.

## Status and preservation

Accepted is zero. The named ordinary errors are INVALID (-22), STALE (-11),
CLOSED (-114), EXHAUSTED (-75), BUSY (-16) and INCOMPLETE (-115), represented as
u64 values. Every reached provider nonzero propagates without narrowing or
remapping. A zero return can mean exact replay, so zero-return counts are not
accounting-event counts.

All ordinary nonzero results preserve public800. Before staging they also
preserve work2216; a reached provider may change private work. Every exact replay
preserves both public and work. The complete phase canonical checks and combined
error precedence are specified in the normative contract.

There is no reset, cancellation, import or unresolved-outcome recovery entry.
An unsupported raw outcome leaves the capture retained and blocks a fresh
capture. Recovery policy and mixed non-CPU serialization remain open.

## Source and validation

The HIA source, deterministic author, ABI document and independent reference are:

- `src/task_accounting_dispatch_receipt.hepta`
- `tools/author_task_accounting_dispatch_receipt.py`
- `compatibility/task-accounting-dispatch-receipt-abi.json`
- `tests/task_accounting_dispatch_receipt_oracle.py`

The original pure-data campaign recorded 185 calls: 59 successes, 126 nonzero
results, 13 continuous histories containing 58 entries, 48 declared fixture
callbacks and 14 modeled accounting commits. Its 740 phase-journal rows and
complete raw records are retained. Ten synthetic provider-reply rows and their
eleven dependent rows are explicitly marked; they do not qualify native provider
behavior.

The actual linked graph contains five objects, 20 ABI records, 13 exports and
12 external relocations, with 6560 metadata bytes. Build295 checked the complete
linked text and all 13 export call graphs. The maximum policy requirement is
61840 bytes within the unchanged 65536-byte capacity, using the fixed
three-times-capacity plus 4096-byte reserve.

Host296 compared all 164 actual native results against completed composed-model
records. It retained 426 disjoint live allocations, 13 continuous histories
with 46 entries, 656 journal rows and 328 fresh source checks. All 113 normal
nonzero returns preserved public800; 11 changed private bytes as expected for
this exact source baseline. The saved phase independently read the original
records with zero subject calls and zero subject DSO loads. A separate passive
review checked the complete original buffers, guards, source bindings and
archives without rerunning the host or model. Whole-kernel stack paths and
hardware event production still require separate integration evidence.

Trusted time/calibration, task and CPU identity issuance, a real receipt producer
at the raw scheduler-result boundary, IRQ/capture-point policy, mixed accounting,
real kernel lifecycle and Linux syscall acceptance remain separate dependencies.
