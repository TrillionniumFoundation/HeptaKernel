# Ordinary raw wait4 normalization and private planning

This component moves PID/options normalization into ordinary HIA and calls the original plan entry in the qualified five-export terminal/wait owner. It accepts complete raw 64-bit argument words as data, constructs the original canonical request, and returns the original private plan. It does not install a default syscall route, consume a child, schedule a task, or copy status/rusage to a user address.

The wait4 source remains `src/task_wait4_plan.hepta`. Its provider is the complete five-export `src/task_terminal_wait.hepta` owner: the four original public function bodies are retained and `native_task_wait_observe` is additionally present. Wait4 imports only the original plan entry. The caller exports `native_task_wait4_plan(raw:readbuf, ledger:readbuf, workspace:mutbuf) -> u64`. The three roots are exactly 64 / 128 / 352 bytes, using six public machine argument words in the existing disjoint profile.

## The fixed Linux rule

The reference is Linux commit [7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/commit/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d), release 7.3.4.

The x86 [syscall wrapper](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/syscall_wrapper.h) passes raw register words through the typed casts in [syscalls.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/syscalls.h). The wait4 declaration uses `pid_t` and `int`. [types.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/types.h) and the x86-64/generic POSIX type headers establish that this PID type is a signed 32-bit int. Consequently, only the low 32 bits of each of these two raw argument words affect wait4.

[kernel_wait4](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c) checks illegal option bits before its `INT_MIN` PID case. Its allowed mask is `0xe000000b`: WNOHANG, WUNTRACED, WCONTINUED, __WNOTHREAD, __WCLONE and __WALL. An option bit outside that mask gives `-EINVAL`. Only after this test does PID `INT_MIN` give `-ESRCH`. The same input can violate both conditions; this entry preserves that order.

The constants WEXITED and WNOWAIT exist in [wait.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/wait.h), but they are outside wait4's accepted mask. They are illegal options for this interface, not merely an unsupported wait4 feature.

This component implements canonical options 0 or WNOHANG, and either any child (`pid_t -1`) or one positive PID. Linux-valid process-group selectors (0 or values below -1) and other Linux-valid option combinations return the component scope code `-95`. That is an explicit implementation boundary, not a claim that Linux itself rejects those valid inputs with the same errno.

## Input and private output

The raw request consists of eight little-endian u64 words:

| Offset | Field | Treatment |
| --- | --- | --- |
| 0 | version | Must equal 1 |
| 8 | expected registry epoch | Complete 64-bit value preserved |
| 16 | authenticated parent PID | Complete 64-bit value preserved |
| 24 | authenticated parent incarnation | Complete 64-bit value preserved |
| 32 | raw wait4 PID word | Low 32 bits classified as signed PID |
| 40 | raw wait4 options word | Low 32 bits checked and normalized |
| 48, 56 | reserved | Both must be zero |

Epoch, parent identity and incarnation are not Linux syscall argument fields. They are supplied by the future trusted current-task boundary and must not be truncated with the PID/options words.

The ledger is the original immutable 128-byte canonical ledger. The private mutable workspace is disjoint from both readonly roots:

| Workspace interval | Meaning |
| --- | --- |
| [0, 64) | Original canonical wait request |
| [64, 352) | Original 288-byte wait plan |
| [64, 72) | The original plan's READY word |

For any-child selection, the canonical pair is selector kind 0 and selector PID 0. For a positive PID, it is kind 1 and the zero-extended positive 32-bit PID. Canonical options are 0 or 1. The rest of the canonical request preserves the complete epoch and parent identity fields.

No status address or rusage address is accepted. The function's location in a future raw-frame syscall path, the active task identity and its actual register provenance still require an independent runtime boundary.

## Refusal, staging and provider call

All three exact shape checks precede payload access. The raw version and reserved words are checked next, followed by Linux's option-mask and INT_MIN order, then the supported option/selector subset. Any refusal at these stages preserves every root, including a workspace containing an older READY plan.

That preservation does not authorize the older plan as the result of the refused invocation. Consumers must honor the current nonzero component status. This entry does not revoke an older plan that was separately authorized for an earlier request; it grants no new authority on failure.

For an admitted raw request, HIA clears the existing private READY word first and writes the full canonical request. It then borrows the readonly canonical interval and mutable plan interval as disjoint siblings and calls the original `native_task_wait_plan` exactly once. Both loans end before the full-u64 provider status is returned. There are no provider replacements, ordinary-gate exceptions or relaxed alias rules.

The original provider checks the complete canonical request, ledger and freshness before writing. On its refusal, the first 64 workspace bytes contain the newly staged canonical request, READY is zero, and the other 280 plan bytes retain their prior contents. The raw request and entire ledger remain unchanged. This is a private preparation contract, not a rollback of a live publication.

On provider success, the workspace contains the original full plan and its canonical request/current-ledger snapshots. Component status 0 is separate from the plan's Linux result, including `-ECHILD`. For LIVE plus canonical options 0, the original plan says PENDING; this is not an observation that a blocking wait returned zero or that a scheduler slept/woke a task.

READY is a private logical marker. The byte-level call order is visible in the source and can be checked at an ordinary controlled import; this component does not promise atomic publication or concurrent ownership.

## Native admission and qualification

The intended closed native graph contains the wait4 caller and the entire qualified five-export owner: two objects, seven ABI records, one external call relocation, and the unchanged capacity-24 gate. The caller contributes two records and the owner five; their complete metadata sections concatenate in caller/provider order to 2,304 bytes without padding. All six complete export graphs require stack analysis. The builder must verify actual emitted counts, every qualified provider byte, both complete native texts and metadata, the exact import signature, and the complete caller-to-provider stack graph.

The current provider pins come from the separately retained owner native report, Git blob `92435f4e0b9421c14bd4939d246c3590dd37d32e`, for component commit `3776f89cc0da2f66ca8ac175cc67e2c2d3817ce3`. The complete owner object SHA-256 is `3a8933a52a6461baacc6491c817dedf38046f028b6ec2e807910d5fe5bab5e19`; its 37,143-byte text SHA-256 is `030c321b4d369315feaad3609b8c441c973ea05f35f8dad75a54e174c8a0af28`. This is a new complete provider identity even though the original four public bodies are retained. Earlier four-export native receipts retain their historical meaning; the current wait4 composition requires fresh qualification.

The fixed standalone reservation remains 65,536 bytes with three-times transitive demand plus 4,096 bytes. No numerical caller bound is assumed from the previous owner alone. The full image must be compiled and measured before a native qualification claim.

The planned ordinary host campaign uses fully allocated legal buffers and normal returns. It includes raw-word/high-bit normalization, simultaneous invalid-options/INT_MIN precedence, preserved full-width control words, no-write preflight refusals even with an older READY workspace, provider-stage effects, source controls that return normally, and all-root/guard replay. The fixed PC/Q35 normal wait fixtures will supply their original full raw option words directly to this HIA entry; Python may compute an independent expected result but must not normalize the subject input first.

Only the supported raw-word planner and its exact qualified-owner composition can earn qualification here. Default wait4 routing, physical task completion, event consumption, safe status/rusage copyout, process groups, waitid, signals, stopped/continued children, ptrace, thread-group policies, PID reuse, concurrent publication and actual block/wake remain outside the component. No faults, invalid pointers, protected-memory probes or changed-machine-code execution are introduced.
