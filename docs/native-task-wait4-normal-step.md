# Ordinary owned-buffer wait4 normal step

This source-only component composes the existing raw wait4 planner with the existing normal-event consumer. It owns the sequence from raw argument admission through private consumption to a kernel-owned result packet. It does not implement the default wait4 syscall.

The four candidate files are `src/task_wait4_normal_step.hepta`, `compatibility/task-wait4-normal-step-abi.json`, `tools/author_task_wait4_normal_step.py`, and this document. No compiler, native entry, guest, CI campaign, or kernel syscall was run to qualify this candidate. Source-model checks are ordinary Python checks, not machine execution evidence.

## Exact existing components

Provider sources and their ABI files were read at repository commit `031b4e0ba33bcf355f05dbdd4ddbcc6fa313ff00`, tree `e7deb31700e358c486ec00906efeb7507cf20d4d`, and verified by complete Git blob and SHA256. The ABI records all four exact source identities. The raw planner source SHA256 is `33b4038fd566b8e9ea2111796ee91c4f508b553cdfc3ba7f62248ad6c9150efa`; the complete five-export terminal/wait owner source SHA256 is `324dac6112cd2663664f009e821ac5b874db9b4283a807c8f185a32d5d02ba3c`.

The direct imports are `native_task_wait4_plan(readbuf,readbuf,mutbuf)->u64` and `native_task_wait_consume(readbuf,mutbuf,mutbuf)->u64`. The raw planner still imports the original `native_task_wait_plan`; all five original owner exports remain present. No provider source or ABI bytes change.

Sources: [raw planner](https://github.com/TrillionniumFoundation/HeptaKernel/blob/031b4e0ba33bcf355f05dbdd4ddbcc6fa313ff00/src/task_wait4_plan.hepta), [five-export owner](https://github.com/TrillionniumFoundation/HeptaKernel/blob/031b4e0ba33bcf355f05dbdd4ddbcc6fa313ff00/src/task_terminal_wait.hepta), and their [raw ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/031b4e0ba33bcf355f05dbdd4ddbcc6fa313ff00/compatibility/task-wait4-plan-abi.json) / [owner ABI](https://github.com/TrillionniumFoundation/HeptaKernel/blob/031b4e0ba33bcf355f05dbdd4ddbcc6fa313ff00/compatibility/task-terminal-wait-abi.json).

## Roots and views

`native_task_wait4_normal_step(raw:readbuf, live:mutbuf, work:mutbuf)->u64` has three complete, disjoint, normally allocated owned roots of exactly **64, 128, 640 bytes**, respectively. The public ABI uses six pointer/length machine words. Shape refusals precede all payload access and preserve all roots.

| work byte interval | Contents |
| --- | --- |
| `[0,128)` | Public result, schema `HIAW4S01` |
| `[128,256)` | Complete staged ledger128 |
| `[256,608)` | Original raw-planner workspace352 |
| `[256,320)` | Canonical request64 within that workspace |
| `[320,608)` | Original plan288 within that workspace |
| `[608,640)` | Original consumer reply32 |

The caller retains exclusive serialized ownership of live and work for the entire operation. Raw is immutable. The request's expected epoch, parent PID and parent incarnation are full-u64 data; this component does not authenticate their origin. Only raw PID/options have the original low-32-bit normalization.

## Admission, consumption and publication

After the three length checks, the component lends live readonly and the planner workspace mutable to the unchanged raw planner. It then ends both loans and compares the actual returned **u64** to zero. An arbitrary nonzero value, including `0x0000000100000000`, is forwarded without narrowing.

Only planner zero permits copying live128 to staged ledger128. The component then lends the original plan readonly, staged ledger mutable and reply mutable as three disjoint sibling ranges. The unchanged consumer fully revalidates the stored request, complete plan and complete current staged ledger. A normal child result changes only the staged ledger from WAITABLE to CONSUMED and increments its registry/consumption epoch; the other dispositions preserve the ledger. All three loans end before the actual consumer u64 return is compared to zero.

Any normal nonzero return leaves the entire live128 and public128 unchanged. Scratch follows the original callee contracts and is not rolled back. In particular, a controlled complete provider can consume the private copy and then normally return a nonzero status; this boundary still does not publish or consume the live ledger. Source-model checks exercise that distinction with complete allocated buffers, then reuse the same roots under the original graph without clearing scratch.

Only the two real zero returns enter publication. All required private values are read before ending the private read loan. Publication writes public payload bytes8..127, copies the complete staged ledger to live128, and writes public READY bytes0..7 **last**. There is no later refusal branch. Old public READY may remain visible inside the exclusive operation; it is not synchronization and supplies no fresh authorization after a refused call. Only the current zero return authorizes the new packet.

This is preservation for ordinary normal nonzero returns with exclusive complete owned buffers. It is not cross-root hardware atomicity, a concurrent-reader protocol, or rollback after a trap/fault. Real task ownership, resource release and address-space behavior are outside this contract.

## Public result

All sixteen words are little-endian u64. `planned_linux_result` uses the original two's-complement Linux-result word; the component status is a separate value.

| Offset | Field | Meaning |
| --- | --- | --- |
| 0 | READY | ASCII bytes `HIAW4S01`, written last |
| 8 | version | 1 |
| 16 | result bytes | 128 |
| 24 | disposition | Original consumer reply disposition |
| 32 | return_result_present | Original fully revalidated plan offset264 |
| 40 | planned_linux_result | Original consumer reply result |
| 48 | wait_status_present | Original consumer reply presence flag |
| 56 | encoded_normal_wait_status | Original consumer reply status |
| 64 | normal_child_pid | Child PID only for disposition3; otherwise zero |
| 72 | consumed_normal_event | Original fully revalidated plan offset256 |
| 80 | registry_epoch_after | Complete staged ledger epoch after consume |
| 88 | normal_event_epoch | Retained original event epoch only for disposition3; otherwise zero |
| 96..127 | reserved | Four zero u64 words |

| Disposition | Planned result | return present | status present | Ledger |
| --- | --- | ---: | ---: | --- |
| 0 BLOCK_PENDING | 0 placeholder | 0 | 0 | Unchanged |
| 1 NOHANG_NO_EVENT | 0 | 1 | 0 | Unchanged |
| 2 NO_ELIGIBLE_CHILD | `-ECHILD` | 1 | 0 | Unchanged |
| 3 NORMAL_CHILD | Child PID | 1 | 1 | Consumed once, epoch advanced |

For BLOCK_PENDING, component zero means the component successfully produced a pending description; it is **not** a completed blocking wait return. For ECHILD, the component returns zero while the public planned-result word holds `-10`. Normal wait status remains `(normal_exit_code & 255) << 8`. This schema is distinct from the waitid result and siginfo layouts.

## Preserved refusal and reuse behavior

The raw planner retains its exact check order: shapes; version and two reserved words; illegal options; PID INT_MIN; Linux-valid but unsupported options; unsupported selectors; original plan admission. The normal subset accepts any child (`pid=-1`) or a positive PID and options0/1. Illegal wait4 options return component `-EINVAL`; PID INT_MIN returns `-ESRCH` after options checking; valid unsupported selectors/flags retain the documented component scope refusal `-95`.

Preflight refusal preserves all roots, including old private READY. Provider refusal after raw staging preserves live/public, staged ledger and consumer reply; canonical request is new, private plan READY is zero, and the other original plan bytes retain their pre-call values. The current nonzero status must be honored even when an older READY value survives elsewhere.

The original planner's full-u64 epoch/parent/incarnation checks and canonical-ledger checks are unchanged. Matching WAITABLE at UINT64_MAX returns `-EOVERFLOW` without consuming or committing. Successful consumption increments the live epoch once. Reusing the old expected epoch refuses; a fresh request at the new epoch reports ECHILD. Retaining scratch after a refused private consumer does not authorize a second live consumption or bypass revalidation.

## Source-only checks and later qualification

The author supports mutually exclusive `--check SOURCE`, `--output NEW_SOURCE`, and `--stdout`; it only reproduces the frozen source and rejects overwriting an output file. Source checks verify the two real full-u64 gates, exact borrow ranges and loan endings, field mapping, payload/ledger/READY order, provider identities, and a deterministic source-text model against an independently written contract oracle. Provider return controls and caller counterexamples remain within complete ordinary owned buffers and are never compiled or executed natively here.

The expected composition is three complete objects, ten ABI records, three external relocations and seven exports. These are source-derived expectations, not measured output. A later independent builder must verify every object's complete text/metadata and all resolved imports, and measure all seven exports under the existing stack rule `3 * (bound + 8) + 4096 <= 65536`. No compiler profile, stack budget or gate is relaxed.

Native prepare/build/nativeverify/host/saved support and actual execution evidence are separate follow-on work. Any native campaign must capture full raw roots and reuse history before assertions, preserve already-happened phase counts on I/O failure, and replay saved records against exact source/tool/object identities. This source packet grants none of that execution credit.

## Linux scope

The fixed Linux [kernel/exit.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c) performs real wait/reap before conditional status/rusage copyout. This component has no user pointers and does not promise that Linux copyout failure preserves a real child. The ABI retains the original pinned primary-source identities.

There is no default syscall61/247/529 wiring, x32 compatibility, task/UID authentication, physical exit, rusage, usercopy, shared-v2, scheduler block/wake, multiple-child registry, process-group/pidfd selection, thread-group flags, signal/stop/continue/ptrace handling, SMP ownership, or fault rollback. Full Linux remains HOLD.
