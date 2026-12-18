# Ordinary waitid normal-event step

## Implemented boundary

`native_task_waitid_normal_step` combines the pinned scalar waitid admission provider with the existing serialized normal terminal-event owner. It accepts an owned raw record, a mutable logical ledger, and a private workspace. Within its explicit subset, it observes a normal event with WNOWAIT or prepares and consumes the event through the original owner, then publishes a normalized private result.

The component supports P_ALL and P_PID, WEXITED, and optional WNOHANG/WNOWAIT. It does not implement a syscall entry, authenticate a task, create or terminate a task, write user memory, supply a UID, or build a Linux siginfo structure. A valid but unsupported selector or option is refused explicitly. Full Linux acceptance remains HOLD.

The production source is `src/task_waitid_normal_step.hepta`; its exact contract and provider identities are in `compatibility/task-waitid-normal-step-abi.json`. The new author is `tools/author_task_waitid_normal_step.py`. No existing owner source, wait4 pin, compiler policy, or default route is modified by these additions.

## Ordinary ABI and released borrowing rules

The sole export has this signature:

```text
native_task_waitid_normal_step(raw: readbuf64, ledger: mutbuf128, work: mutbuf544) -> u64
```

Three pointer/length pairs use six machine words. The profile is the unchanged `hepta.hia.program.disjoint.v1`, with ordinary read/write/trap effects. Every exact length is checked as a full-width usize before payload access. All roots must be fully allocated and stable; both mutable roots must be disjoint from one another and from raw. External code supplies serialized exclusive ledger ownership for the whole call.

The [released subview overlay](../tools/hia_link_subviews_overlay.py) accepts a readbuf parent for `borrow.read_range`. The [released disjoint overlay](../tools/hia_link_disjoint_overlay.py) proves sibling ranges and requires derived loans to stay within one block. The [existing support fixtures](../tests/hia_link_disjoint_support.py) demonstrate both read-parent subviews and ordinary calls using disjoint sibling views. Their exact source blobs are pinned in the ABI.

This caller uses those existing operations directly. Each borrowed view is created, used and ended in one block. Loans end in reverse creation order before any branch. Root parameters cross CFG edges only after all their derived loans have ended.

There are four ordinary imports:

| Import | Exact roots | Role |
| --- | --- | --- |
| `native_task_waitid_admit` | read 24, mutable 32 | Existing low32 scalar admission |
| `native_task_wait_plan` | read 64, read 128, mutable 288 | Original consuming plan |
| `native_task_wait_consume` | read 288, mutable 128, mutable 32 | Original validated logical consumption |
| `native_task_wait_observe` | read 64, read 128, mutable 32 | Read-only WNOWAIT observation |

Each import has one direct call site. The expected linked graph contains the new caller and two complete unchanged provider objects: three objects, eleven ABI records, four external relocations, and 3,616 metadata bytes. The per-object record counts are 5/1/5 and metadata sizes are 1,632/352/1,632. These are qualification requirements, not a claim that the new caller has been compiled.

## Raw request and private workspace

Raw contains eight little-endian u64 words:

| Offset | Field | Interpretation |
| --- | --- | --- |
| 0 | raw which | Low32 interpreted by the original admission provider |
| 8 | raw upid | Low32 interpreted by that provider; ignored and normalized to zero for P_ALL |
| 16 | raw options | Low32 interpreted by that provider |
| 24 | version | Exactly 1, with no truncation |
| 32 | expected registry epoch | Full u64 |
| 40 | parent PID | Full u64, checked by the owner |
| 48 | parent incarnation | Full u64 |
| 56 | reserved | Exactly zero, with no truncation |

No infop or rusage pointer is present. Parent and epoch scalars assert a logical expectation; they do not authenticate the caller.

Work has five contiguous regions:

| Region | Byte interval | Size |
| --- | --- | ---: |
| Public normalized result | [0,128) | 128 |
| Private scalar admission | [128,160) | 32 |
| Private canonical owner request | [160,224) | 64 |
| Private original owner plan | [224,512) | 288 |
| Private owner reply | [512,544) | 32 |

The last 416 bytes are scratch. Their contents are fully observable for tests but are not a public output ABI. They may change on refusal. Every nonzero component return preserves the complete ledger and the first 128 workspace bytes; raw is unchanged on every path. Allocation tails and guards lie outside all written ranges.

## Admission and owner calls

The check order is deliberate:

1. Check all three exact full-width root lengths.
2. Require raw version 1 and reserved zero, without truncating either word.
3. Borrow the first 24 raw bytes and call the unchanged scalar admission provider. Honor its current full-u64 return before reading its private output.
4. Require normalized selector 0 or 1 and normalized options exactly 4, 5, 16777220 or 16777221. Any other scalar-valid combination returns component status -95 before ledger admission.
5. Fully stage the original owner's 64-byte canonical request and invalidate the private plan READY word at workspace offset 224.
6. With WNOWAIT, call the observer. Otherwise, call the original planner and call the original consumer only after a zero planning return.
7. After a zero terminal owner return, write every public result word and write READY last.

The consuming canonical options are 0 or WNOHANG. The observing canonical options are the full WNOWAIT or WNOWAIT|WNOHANG word. WEXITED has been admitted as the only supported event class; the caller maps it to the owner's normal-terminal-event scope. It never silently accepts WSTOPPED, WCONTINUED, thread-group flags, process groups or PIDFD, and never removes WNOWAIT to force the consuming planner to accept a request.

The canonical request carries version 1, the full expected epoch, parent PID and incarnation, the admitted selector/PID, the preserved owner options, and reserved zero. P_ALL uses the admission provider's normalized zero PID; P_PID uses its validated positive signed32 PID.

The caller passes the existing ledger directly to the providers. It does not construct a substitute ledger or alter the expected epoch to bypass headroom. A matching WAITABLE event at epoch MAX can be observed successfully; the consuming plan still refuses it with -75. Other owner refusals, including invalid canonical ledger -5 and stale identity/epoch -11, are forwarded without reinterpretation.

The provider contracts guarantee unchanged ledger on refusal. The caller has no component-error branch after successful consumption. Every subsequent normalization read, shift and store uses a fixed, shape-proven bound. This guarantee concerns ordinary returns with valid owned buffers; it is not a hard-fault rollback or concurrent publication guarantee.

## Normalized public result

The 128-byte public region is sixteen little-endian u64 words:

| Offset | Field | Meaning |
| --- | --- | --- |
| 0 | READY | ASCII HIAWID01, little-endian 0x3130444957414948; written last |
| 8 | version | 1 |
| 16 | result bytes | 128 |
| 24 | disposition | Owner BLOCK=0, NOHANG=1, NO_CHILD=2, NORMAL_EVENT=3 |
| 32 | return-result-present | Zero for BLOCK; one otherwise |
| 40 | planned Linux result | -ECHILD for NO_CHILD; zero otherwise |
| 48 | event-present | One only for NORMAL_EVENT |
| 56 | normal event code | CLD_EXITED=1 for a normal event; zero otherwise |
| 64 | child PID | Normal event PID; zero otherwise |
| 72 | exit code | Normal encoded status shifted right by eight, masked to low8 |
| 80 | encoded wait status | Original normal status; zero without an event |
| 88 | event-consumed | One only for a normal event on the consuming path |
| 96 | observation-only | One when WNOWAIT is present, including no-event decisions |
| 104 | registry epoch after | Current complete ledger epoch at ledger offset 16 |
| 112 | event epoch | Retained original event epoch at ledger offset 96, or zero without an event |
| 120 | reserved | Zero |

A zero component return means this private operation completed. It does not by itself mean a Linux waitid syscall completed successfully. NO_CHILD is component success with a separate -ECHILD result. BLOCK has return-result-present zero; its zero result word is only a placeholder and must not be returned as a completed blocking wait.

For a normal event the planned waitid result is zero, while the event PID is retained separately at offset 64. The normal event code and low8 exit code follow the pinned Linux [wait_task_zombie and waitid syscall paths](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c). The [wait constants](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/wait.h) and [CLD_EXITED definition](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/siginfo.h) are pinned to the same commit. Their exact blobs and SHA256 values are in the ABI.

The existing consumer writes ledger offsets 104, 80 and 16 for an event: consumption epoch, CONSUMED state, and registry epoch. It preserves the original status, identity and event epoch at ledger offset 96. Accordingly, public registry-epoch-after and event-epoch are separate fields and may differ. The caller never manufactures an event epoch from the post-consumption registry value.

READY describes this private result only. Callers must require the current component return to be zero. A refusal can leave an earlier READY and all earlier public bytes intact; those bytes do not become a fresh result. Private admission or plan words may also retain earlier values and confer no authority by themselves.

This layout is not binary-compatible with Linux siginfo. It contains no UID, signal-number, rusage, user pointer or copyout claim. No zero UID is invented. A future copyout failure after logical consumption must not be represented as an automatic rollback of the consumed event.

## Source reproduction and qualification

The new author embeds the complete reviewed caller text, checks its SHA256 and function/import inventory, requires one direct call site per import, and rejects blank HIA lines or an extra final LF. It imports only Python standard-library modules. It does not compile or execute the generated HIA, modify providers, or invoke a host campaign. Optimized Python execution is explicitly refused.

These are commands for a later available executor, not execution receipts:

```sh
python3 -I -S -B tools/author_task_waitid_normal_step.py --check src/task_waitid_normal_step.hepta
python3 -I -S -B tools/author_task_waitid_normal_step.py --output /fresh/path/task_waitid_normal_step.hepta
```

Output creation is exclusive and refuses an existing path. The author reports source reproduction separately from native qualification.

At initial authoring the shared executor was offline. JavaScript text/hash checks and complete Git-blob readbacks were performed. The source-wire checks covered complete blocks, unique SSA definitions within each function, typed call/branch parameter counts, and same-block loan completion. Python AST parsing, execution of this author, HIA compilation, stack analysis, native caller entries, Linux-reference calls and guest execution had not been performed. None of those qualifications is inferred from source review.

Fresh qualification must bind the exact caller and both complete provider objects, all eleven metadata records, all four original relocation targets and the fully linked text. It must verify the provider receipts against their source identities; selecting a matching export name alone is insufficient. All seven exported call graphs must satisfy the unchanged 65,536-byte standalone reservation and 3x+4096 policy. This does not prove the stack of a future runtime callback.

A meaningful owned-buffer host campaign must separately cover:

- All admitted selector/option combinations, upper raw argument words, scalar-invalid inputs, and legal-but-unsupported combinations, including precedence against malformed ledgers.
- Complete raw, ledger, public output, allocation tails and guards on every case. Private scratch must be retained in full even when its contents are intentionally outside the output oracle.
- Repeated WNOWAIT observations followed by a real same-allocation consumption, stale old-epoch requests, and a fresh request observing the retained CONSUMED record.
- Epoch MAX observation success and consuming refusal, with old public READY retained on failure. Cases must distinguish an older event epoch from the post-consumption registry epoch.
- BLOCK result absence, NOHANG zero result, component-success ECHILD, normal event result zero with a separate PID, status decoding, current-return authority and rejection of meaningful normal-return source controls.

Attempt, returned and validated counts must remain distinct, and raw observations must be saved before semantic assertions. A saved-byte replay adds no native entries. An owned-buffer oracle or a host operating-system comparison does not establish guest syscall routing or task-lifecycle integration.

## Remaining runtime integration

The existing ledger is a serialized logical owner, not the kernel's general task table. External current-task and parent authentication, publication of a genuinely completed terminal event, physical resource release, child inventory and reuse, process groups, PIDFD lookup, signal/thread policies, concurrent wait ownership, scheduler block/wake, complete siginfo/UID/rusage handling, and safe user copyout remain separate obligations.

Default runtime waitid syscall 247, x32 syscall 529, wait4 routing and the prior wait4 provider pins remain unchanged.
