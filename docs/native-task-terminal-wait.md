# Ordinary normal terminal-event, wait plan, and observation

## Implemented boundary

This component owns one serialized, kernel-private logical ledger with a permanent parent and one child slot. Both are independent, single-thread process leaders. It accepts an externally authenticated normal terminal event, records the low eight exit-code bits as a wait status, prepares and validates a complete wait decision, consumes an eligible event once, and observes an eligible normal event without consuming it. It does not create, schedule, stop, reclaim, or execute a task. A field or scalar in a request cannot prove that physical resources have finished their lifetime.

The five ordinary HIA exports are in `src/task_terminal_wait.hepta`. The complete ABI is `compatibility/task-terminal-wait-abi.json`. They use the unchanged released disjoint profile: one complete object, five export records, no imports, no external relocations, and the existing 24-object admission capacity. No privileged provider is loaded or called.

The [lifecycle integration audit](https://github.com/TrillionniumFoundation/HeptaKernel/blob/b8cf7cd0656f4990e800d31a11dcaf7aca9e05a8/docs/native-process-lifecycle-integration-audit.md) distinguishes this missing ownership boundary from the existing task snapshot, worker retirement, ready-queue exchange, and process-exit record. Those existing facilities are not replaced or credited as a general child/wait owner here. Default runtime syscall 61 remains outside this component's qualification.

## Linux primary scope

The semantic reference is [Linux 7.3.4 at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d). The ABI pins complete Git blob identities of [kernel/exit.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c), [include/uapi/linux/wait.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/wait.h), and [the x86-64 syscall table](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/syscalls/syscall_64.tbl).

The normal exit and exit_group paths encode `(error_code & 255) << 8`. In the admitted default waitable-child policy, an eligible terminal child yields its PID and this status; an eligible live child with WNOHANG yields zero without writing a user status; no eligible child yields ECHILD. A blocking wait for an eligible live child needs scheduler and wakeup ownership. This component reports a private BLOCK disposition for that pending work, rather than inventing a user-visible return.

Linux selects one zombie consumer with a state transition and performs user-status copyout after the wait operation. This component supplies a serialized logical transition and a kernel-owned result only. It does not claim Linux's concurrent atomic ownership, resource accounting, notification, or copyout. A future copyout failure must not be described as automatically rolling back a consumed event.

The separate normal Linux reference maintained in `tests/linux_process_wait_normal_reference.py` and `tests/linux_reference/process_wait_normal_init.c` exercises actual fork/wait behavior. The consuming interface accepts canonical options 0 or 1 only. The observation interface requires WNOWAIT or WNOWAIT|WNOHANG. Raw syscall high-word option normalization is a separate adapter obligation.

## Public roots

Every public function checks all three exact byte lengths before any payload read or write. Roots must be fully allocated, stable, and disjoint wherever a mutable root is involved. Read-only inputs can only be shared according to the unchanged borrow rules. Callers must hold exclusive serialized ownership of the ledger throughout each call.

| Export | Root 1 | Root 2 | Root 3 |
| --- | --- | --- | --- |
| `native_task_normal_terminal_publish` | publish request, read 64 | ledger, mutable 128 | reply, mutable 32 |
| `native_task_wait_plan` | wait request, read 64 | ledger, read 128 | plan, mutable 288 |
| `native_task_wait_plan_validate` | wait request, read 64 | ledger, read 128 | plan, read 288 |
| `native_task_wait_consume` | plan, read 288 | ledger, mutable 128 | reply, mutable 32 |
| `native_task_wait_observe` | canonical observe request, read 64 | ledger, read 128 | reply, mutable 32 |

All exports return a full u64 component status. Zero means that the requested private operation completed. A planned Linux result such as ECHILD is a separate word in the plan/reply. No component status is inferred from the child's exit status, which can itself be zero.

## Canonical ledger

The ledger contains sixteen little-endian u64 words:

| Offset | Meaning |
| --- | --- |
| 0 | magic 0x3130304c54414948 |
| 8 | version 1 |
| 16 | nonzero registry epoch |
| 24, 32, 40 | parent PID, nonzero incarnation, TGID equal to PID |
| 48, 56 | child PID and nonzero incarnation |
| 64, 72 | child's parent PID and incarnation, exactly matching the parent |
| 80 | EMPTY=0, LIVE=1, WAITABLE=2, CONSUMED=3 |
| 88 | normal encoded wait status |
| 96 | event epoch |
| 104 | consumption epoch |
| 112 | child TGID equal to child PID |
| 120 | terminal syscall kind, 60 or 231 for an event |

Parent and occupied child PIDs are in 1..INT_MAX and differ. EMPTY requires the entire child extent [48,128) to be zero. LIVE requires status, event epoch, consumption epoch, and terminal kind to be zero. WAITABLE and CONSUMED require a normal status with no bits outside 0xff00, a nonzero event epoch no newer than the registry, and kind 60 or 231. WAITABLE has consumption epoch zero. CONSUMED has consumption epoch strictly newer than the event and no newer than the registry.

The owner preserves both task incarnations, all identity/parent links, and the original event during consumption. It does not clear the slot, reuse a PID, or initialize a child. CONSUMED remains a retained identity/event record. Future reuse needs a separate quiescence and fresh-incarnation contract. Later externally serialized registry changes are representable, so event/consumption epochs need not equal the current registry epoch.

## Normal terminal publication

The 64-byte request is eight u64 words: version 1, kind 60 or 231, expected registry epoch, child PID, child incarnation, parent PID, parent incarnation, and raw normal exit code.

Admission order is exact: all root shapes; request version; supported terminal kind; complete canonical ledger; expected epoch and all handles; LIVE subject; epoch headroom. Every refusal preserves the entire ledger and reply, including allocation tails and external guards in the host campaign.

Success calculates low8<<8, records status/event/terminal kind, transitions LIVE to WAITABLE, and increases the registry epoch once without wrapping. The registry word is written after the other ledger event words. The reply contains child PID, encoded status, event epoch, and kind. This source ordering is not a concurrent atomic-publication guarantee; normal host terminal snapshots do not observe intermediate stores.

The request is an assertion by the future authenticated owner that the event is ready for logical publication. Neither kind 60/231 nor a zero exit code proves FD closure, address-space teardown, CPU detachment, or resource reclamation.

A LIVE ledger at epoch MAX-1 can publish an event at epoch MAX. A subsequent normal-result wait plan is refused with -75 and the event remains WAITABLE. Publication checks its own increment and does not reserve an additional consumption epoch. The normal-buffer host campaign is designed to cover this boundary explicitly.

## Waiting, freshness, and consumption

The wait request contains version 1, expected registry epoch, parent PID, parent incarnation, selector kind, selector PID, options, and a zero reserved word. ANY=0 requires selector PID zero; EXACT=1 requires a positive PID no larger than INT_MAX. Only canonical options 0 and WNOHANG=1 are admitted. Other option words return unsupported-profile status, not an invented Linux validation rule.

Preparation validates the complete request and canonical current ledger before modifying its private output. A missing, consumed, or unmatched child produces NO_ELIGIBLE_CHILD with Linux result -ECHILD. A matching LIVE child produces NOHANG_NO_EVENT/result zero with WNOHANG, otherwise BLOCK_PENDING with no return-result-present bit. A matching WAITABLE child produces NORMAL_CHILD_RESULT with PID/status. Only this consuming disposition requires registry epoch headroom.

The 288-byte plan has a 64-byte header, complete request at offset 64, complete ledger at offset 128, and four tail words at offset 256. Header fields are READY 0x3130505754414948, version 1, lengths 64/128/288, disposition, Linux result, and wait status. Tail fields are consume-event, return-result-present, wait-status-present, and reserved zero. Only NORMAL_CHILD_RESULT has consume and status-present set. The status word is zero otherwise; it does not request a user-status write.

Preparation replaces the complete private plan only after admission, writes every byte deterministically, and writes READY last. READY means the plan matches its snapshot, not live commitment or atomic publication. A refused preparation leaves old output unchanged, including an old READY value.

Validation repeats request/canonical/handle/headroom admission, recomputes every result/presence word, and compares the complete request/ledger plus every header/tail word. It writes nothing. Repeated validation succeeds only while complete current state matches; it does not consume.

Consumption applies the same validation to the embedded request, entire plan, and current ledger. Only NORMAL_CHILD_RESULT changes the ledger: consumption epoch becomes current+1, state becomes CONSUMED, and registry epoch advances once. Identity and original event remain. Other dispositions leave the ledger unchanged. Every successful disposition writes the kernel reply as disposition, Linux result, wait status, and status-present. A second use of an old consuming plan is stale. Nonconsuming repeated calls also revalidate current state.

## Read-only normal observation

`native_task_wait_observe` accepts a 64-byte canonical wait request, a read-only 128-byte ledger, and a mutable 32-byte reply. Its exact root lengths, u64 component result, ordinary read/write/trap effects, and ownership rules follow the existing owner. It has no imports or privileged operations.

The request keeps the full WNOWAIT bit. Its only supported option words are WNOWAIT=16777216 and WNOWAIT|WNOHANG=16777217. These are canonical owner options, not the raw Linux waitid option domain. A future syscall adapter must independently admit raw selectors and options, including the requested event class, then build this request without silently discarding WNOWAIT.

The shared internal admission helper takes an explicit mode. Mode 0 admits the original consuming options 0 or 1; mode 1 admits exactly the two observation options. Both modes retain the original format, selector, option, canonical-ledger, epoch, and parent-handle check order. The original consuming wrapper then performs its original event-dependent epoch-headroom check. Observation needs no increment and does not run that check. The common classifier tests the WNOHANG bit; this has identical behavior on the original options 0/1 domain.

Successful observation writes the same four-word private reply format used by consumption:

| Disposition | Linux-result word | Wait-status word | Status-present word |
| --- | --- | --- | --- |
| BLOCK_PENDING=0 | 0 | 0 | 0 |
| NOHANG_NO_EVENT=1 | 0 | 0 | 0 |
| NO_ELIGIBLE_CHILD=2 | -ECHILD | 0 | 0 |
| NORMAL_CHILD_RESULT=3 | child PID | encoded normal status | 1 |

The request and complete ledger remain unchanged on every path. All admission checks precede reply writes; any nonzero component return preserves the entire old reply. Callers must use the current return value to decide whether the reply belongs to this call. A retained reply from an earlier success does not authorize consumption after a later refusal.

A matching canonical WAITABLE event at registry epoch MAX can be observed successfully and repeatedly. The original consuming preparation and consumption still refuse that event with -75 because advancing the epoch would wrap. Observation neither strips WNOWAIT to enter the consuming planner nor changes the ledger or its expected epoch to obtain a different result.

The 32-byte reply is an observation, not a 288-byte consuming plan. It grants no consume-event authority and changes no state, event epoch, or consumption epoch. The private result carries a child PID and encoded wait status. It is not the Linux waitid syscall return value or a siginfo structure; UID, rusage, output copy, and scheduler wakeup remain separate runtime obligations.

## Component refusals

| Full-u64 result, shown signed | Meaning |
| --- | --- |
| 0 | private operation completed |
| -22 | wrong shape or request format |
| -5 | invalid canonical ledger or inconsistent plan |
| -11 | stale registry epoch or task/parent handle |
| -95 | terminal kind or canonical option outside this profile |
| -114 | publication subject is not LIVE |
| -75 | a required registry increment would wrap |

Consume validates the embedded wait request before plan consistency, so a malformed embedded request keeps its format/unsupported/stale refusal. All fallible checks precede writes. Required headroom is checked before the bounded increment.

## Source reproduction and qualification of this revision

`tools/author_task_terminal_wait.py` is a new source-reproduction script. No historical author script was found in the fixed baseline tree. The new script embeds the complete original HIA source from Git blob `4e3b888353dc359f717af19304c7177f189d80a3` with SHA256 `04ad76ec065938789e4a57807cb30103e8e941d71ba31ab42022610dae3c6669`, then applies explicit bounded transformations.

The candidate preserves all four original public function bodies and sixteen of the eighteen original function bodies byte for byte. The two changed originals are the consuming check wrapper and the WNOHANG classifier predicate. The new observation export and shared admission helper are appended after the original eighteen functions. The old source-control anchors remain present. The script verifies the complete expected source hash, exact function order, absence of blank HIA lines, and exactly one final line feed.

The following are reproduction commands for a later available executor; they are not execution receipts:

```sh
python3 -I -S -B tools/author_task_terminal_wait.py --check src/task_terminal_wait.hepta
python3 -I -S -B tools/author_task_terminal_wait.py --output /fresh/path/task_terminal_wait.hepta
```

The output mode uses exclusive creation and refuses to overwrite an existing file. The author explicitly refuses optimized Python execution.

This revision was authored while the shared executor was offline. Its authoring record contains JavaScript text/hash checks and complete Git-blob readbacks. Python AST parsing, execution of the author, compilation, new object metadata/text binding, stack analysis, native host campaigns, Linux-reference execution, and guest execution had not been performed at that point.

Adding an export changes the complete provider object identity. Historical four-export object, text, and stack receipts remain evidence for their original source only. The five-export owner needs a fresh complete-object qualification, all five reachable export stack graphs, the unchanged legacy four-entry campaign and source controls, and a separate observation campaign including repeated observations and epoch-MAX histories. Every consumer that pins the owner must be requalified against the new provider identity. In particular, the existing two-object wait4 graph grows from six to seven ABI records while retaining its original one external relocation; its old fixed provider and graph identities cannot qualify the new object.

## Remaining runtime obligations

Actual current-task/frame authentication; child creation; parent notification; signal/autoreap policy; thread groups; process groups; ptrace; namespaces; reparenting; scheduler block/wake; resource accounting/reclamation; user output; and PID/slot reuse remain unimplemented by this component. Raw waitid syscall dispatch, siginfo normalization/copyout, stopped/continued/signaled events, and raw wait4 normalization are outside the admitted subset. The new WNOWAIT support is limited to canonical read-only normal-event observation. Default waitid syscall 247 and x32 syscall 529 remain outside this component, alongside default wait4 syscall 61.

The standalone stack proof must use the complete compiled object and all five reachable export graphs under the unchanged 65,536-byte reservation and 3x+4096 policy. This is not a full callback proof. No default runtime source, provider, lock, assembly entry, or scheduler is modified. Native and host receipts must come from actual execution before the authored component is called qualified.
