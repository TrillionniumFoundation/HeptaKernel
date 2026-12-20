# Normal-buffer qualification of terminal/wait ownership

## Scope and execution attribution

The legacy campaign in `tests/test_task_terminal_wait.py` calls the four original ordinary exports from the complete, admitted five-export object built by `tests/task_terminal_wait_build_support.py`. It compares fully allocated roots with an independent Python byte model. The contract and Linux primary scope are in [native-task-terminal-wait.md](native-task-terminal-wait.md).

The designed inventory is **5,678 normal-return calls**: 5,614 original cases, 32 original witnesses, and 32 separately compiled source controls. Thus 5,646 entries use the original complete object and 32 use a control object. Each control retains all five exported ABI records and passes the unchanged capacity-24 native gate with one object, five records and zero relocations before loading. The legacy campaign makes zero observe calls. There are no external providers or controlled provider fixtures.

The entry inventory is publish 1,469, prepare 1,124, validate 1,670, consume 1,415. Preparation-only output is a pure model and source-anchor check; it is explicitly not compilation or native qualification. A PASS receipt requires every designed entry to return normally, the complete guarded-root replay, all control observations, complete original/control text custody, and source/tool readback.

No task is actually created, terminated, scheduled, awakened, or reclaimed. There is no privileged host execution, guest boot, actual wait syscall, user copyout, invalid-pointer case, protected-memory case, deliberate fault, or executed machine-code patch. The source controls are compiled through the original released compiler; no executable bytes are modified. Normal host snapshots observe terminal state and ordinary return values, not intermediate publication order, hardware authentication, or atomic concurrency.

## Five-export owner and separate observation campaign

The current complete owner retains the four original public function bodies and adds `native_task_wait_observe(q:readbuf64, ledger:readbuf128, reply:mutbuf32)`. The shared request checks preserve the original consuming path and its epoch-headroom refusal. Observation requires the full canonical WNOWAIT word, optionally with WNOHANG, and can report a matching event at registry epoch MAX without reserving a later consumption epoch. The ledger and request remain readonly; a nonzero observation status preserves the complete reply.

The separately retained qualification summary (Git blob `bf23322824ddb8a22a1d674eb85fc89c9045eda0`) records the 5,678-entry legacy campaign and a separate 1,102-entry observation campaign. The complete native report (Git blob `92435f4e0b9421c14bd4939d246c3590dd37d32e`) binds object SHA-256 `3a8933a52a6461baacc6491c817dedf38046f028b6ec2e807910d5fe5bab5e19`, text SHA-256 `030c321b4d369315feaad3609b8c441c973ea05f35f8dad75a54e174c8a0af28` over 37,143 bytes, and the complete 1,632-byte five-record ABI section. Required standalone capacities for publish / plan / validate / consume / observe are 27,232 / 29,152 / 31,264 / 35,632 / 27,472 bytes. These are recorded owner results, not a new CI execution caused by this workflow edit.

`tests/test_task_wait_observe.py` keeps its own prepare, host and saved-replay reports. Its inventory is 1,054 observation calls plus 16 plan, 8 validation and 24 consumption calls. Eight histories repeat observation before consuming once and checking stale/fresh queries; eight MAX-epoch histories retain a readable event while the old consuming operations still refuse overflow. The source-derived CI expectation is 240 root reuses, with all request, ledger, reply, tail and guard bytes replayed. It introduces no compiled source controls and does not replace the legacy 32-control campaign.

The owner workflow runs both populations and keeps their counts separate: 6,748 entries use the qualified original object and 32 use the ordinary source controls, for 6,780 entries in total. The new observation receipt must pass its own full replay. Previously saved qualification remains attributed to its exact source; the updated workflow earns a new result only when it actually runs.

## Independent byte model

The model decodes little-endian u64 fields directly and applies the documented canonical ledger, handle/epoch, and request rules. It constructs the entire 288-byte expected plan independently of the source's per-byte helpers. Validation compares this complete result. Publish and consume calculate complete expected ledger/reply bytes and retain every unnamed byte.

The model keeps component statuses separate from planned Linux results. A zero return from prepare/consume can contain -ECHILD as the planned Linux result. A blocking-live decision has result-present false. A WNOHANG no-event decision has result zero, status-present false, and no event consumption. These private fields do not model user-status writes.

All u64 error results are compared at full width. Error precedence covers invalid shapes before payload interpretation; publish version/kind before canonical state; canonical state before handle freshness; stale handles before subject state; wait format/selectors before options; options before canonical state; and canonical state before freshness. Consume checks the stored request before plan consistency, so malformed stored format/options/epochs can precede an invalid READY error.

## Coverage inventory

| Category | Original cases |
| --- | ---: |
| Every low-eight-bit exit value for both terminal kinds | 512 |
| Every bit of a full-u64 exit code, with a fixed nonzero low-byte witness | 128 |
| EMPTY/LIVE/WAITABLE/CONSUMED, ANY/exact/unmatched selector, both options, ordinary/MAX epochs | 136 |
| Every encoded normal wait status through prepare, validate, consume | 768 |
| Every plan byte, low/high byte bit, through validate and consume | 1,152 |
| Every current-ledger byte, low/high byte bit, through all four entry kinds | 1,024 |
| Every request byte, low/high byte bit, through publish/prepare/validate | 384 |
| All 64 bits of each relevant publish/wait epoch or identity handle | 512 |
| Malformed declared shapes, with complete legal allocations | 64 |
| PID/incarnation/epoch boundaries | 12 |
| Publication to a non-LIVE canonical subject | 3 |
| Error-precedence combinations | 12 |
| Noncanonical option words, including high-word values | 7 |
| Sixty-four complete state histories on reused actual roots | 896 |
| Final registry epoch and retained unconsumed event | 4 |
| **Total original cases before the 32 witnesses** | **5,614** |

An altered plan is not automatically declared invalid. The independent model admits a changed plan when it is still a fully consistent plan for the stored request and current ledger. For example, a coherent options change can preserve the same terminal-child decision. Plans are not cryptographic capabilities; their roots belong to the authorized kernel owner.

Malformed lengths are limited to 0, 1, N-1, N+1, N+8 and one all-zero-length case per export. Every pointer still refers to a complete valid allocation containing at least the canonical N bytes and every declared byte. Each allocation also has a retained 16-byte payload tail and two 64-byte guards. There are no forged high-length values or pointers to inaccessible memory.

## Real root histories

For two terminal kinds, eight exit codes, two selectors, and two options, each history makes fourteen actual entries: prepare/validate a live decision; obtain its nonconsuming private result; publish the normal event; reject the old live plan; prepare the event result; validate it twice; consume once; reject the old event plan and duplicate consumption; prepare ECHILD for the retained CONSUMED record; obtain that result; validate it again.

The harness passes the actual previous allocations into later calls. It asserts their bytes without resetting them, retains their addresses, and archives all addresses/terminal bytes. The replay verifies **1,924 root reuses without host reset**, including the four exhaustion cases. Repeated validation has no logical consumption; old consuming plans cannot consume twice. Consumed identities and parent links remain intact.

A LIVE ledger at MAX-1 can publish to WAITABLE at MAX. The next matching consuming plan returns -75 while retaining the event. A nonmatching selector can still produce ECHILD without incrementing an epoch. This is the source's explicit bounded protocol; publication does not promise future consumption capacity.

## Normal source controls

Thirty-two compiling controls cover exit masking/shift; event/registry/state/kind publication; reply fields and full return value; version/kind/headroom admission; live/no-child/ready decisions and ANY matching; READY/result/presence/private snapshots/reserved tail; full plan/request/ledger/status validation; and consumption epoch/state/reply presence.

Each control has a separate original-object witness whose complete result must match the model, followed by one normal control-object return whose complete result must differ. All byte-copy changes remain within allocated, declared roots. The request-snapshot control omits the nonzero options word; the ledger-snapshot control omits the nonzero terminal kind. These witnesses are deterministic and cannot disappear because a random trailing byte happens to be zero.

## Complete evidence and custody

Every call saves the full before/after allocation payload and all guards, exact declared lengths, expected/actual u64 result, model decision, original/control attribution, sorted nonoverlapping allocation ranges, and reuse identities. The attempt journal is written before entry and after normal return. The compressed complete trace is emitted before comparison, so a semantic failure retains its first discrepancy.

The complete replay covers **2,576,640 terminal payload bytes**, **5,153,280 before-and-after payload bytes**, and **2,180,352 guard bytes**. Replay is pure Python and adds zero native calls. It verifies the exact seed-derived inventory, readonly-root preservation, all original nonzero-refusal roots unchanged, and both journal rows per entry.

The host rereads all original/control source and compiler outputs, both empty-PATH compilation generations, every native gate artifact, each complete linked object and its full loaded text, all four export addresses from the same library base, the complete five-record ordinary ABI section, exact source-input closure, and selected host tools. Qualification uses fresh owned data from a retained random seed; no previous host PASS is substituted.

The dedicated workflow preserves prepared/native/legacy-host/observation-host/source-state/CI reports, both prepared inventories and all compiler directories. It checks the actual source HEAD against GITHUB_SHA, tracked differences, and untracked repository state. Pinned external checkouts live under the existing ignored .toolchain directory, without weakening source-state checks.

## Remaining integration

This is the logical normal-terminal, wait-plan and readonly-observation boundary only. The separately maintained Linux reference observes actual normal fork/wait behavior; this host receipt records zero Linux reference executions. Raw syscall adapters and caller compositions require their own qualification. Task/current-frame authentication, resource teardown, scheduler block/wake, parent notification, copyout, and slot reuse still require separate implementation and evidence. Standalone stack bounds do not qualify the full default callback path or default wait4.
