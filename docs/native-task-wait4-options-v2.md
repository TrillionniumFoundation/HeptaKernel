# Raw wait4 options for the normal-child ledger

`src/task_wait4_plan_v2.hepta` extends the ordinary raw wait4 adapter to all
64 combinations of the Linux-accepted option bits. It composes the complete,
unchanged `task_terminal_wait.hepta` owner. The earlier v1 source, ABI, native
objects and evidence retain their original identities.

The public export is `native_task_wait4_plan_v2(raw, ledger, workspace) -> u64`.
The three roots remain exactly 64, 128 and 352 bytes, consuming six machine
argument words under `hepta.hia.program.disjoint.v1`. The source checks every
root length before reading a payload. Read-only roots can share storage under
the existing profile; the mutable workspace must be exclusive and disjoint.

## Behavior added

The original ledger represents one permanent, single-thread parent and one
ordinary, independent SIGCHLD child. The child can be EMPTY, LIVE, WAITABLE
after normal exit, or CONSUMED. The parent and occupied child have different,
positive `pid_t` identities. The caller supplies the existing exclusive,
authenticated current-task and default-waitable-child policy.

| Option | Treatment in this ledger |
| --- | --- |
| `WNOHANG` | Preserved as canonical option 1. A matching LIVE child produces the original no-event result. |
| `WUNTRACED` | Normal terminal children remain eligible. No stopped event is introduced. |
| `WCONTINUED` | Normal terminal children remain eligible. No continued event is introduced. |
| `__WNOTHREAD` | The only child belongs to the sole parent thread. |
| `__WALL` | The ordinary child is eligible regardless of `__WCLONE`. |
| `__WCLONE` without `__WALL` | The ordinary SIGCHLD child is excluded, producing the original owner's `-ECHILD` plan. |

The new adapter preserves every legal options combination instead of returning
v1's `-EOPNOTSUPP` for all non-WNOHANG bits. Canonical options passed to the
owner are `LOW32(raw_options) & WNOHANG`. This simplification is specific to the
normal terminal states modeled by this ledger; it does not assert that those
flags are interchangeable in a general Linux process table.

## Excluding an ordinary child

For `__WCLONE && !__WALL`, the adapter stages an EXACT selector for the complete
authenticated parent PID. It does not fabricate a result, alter the ledger or
skip the original provider. The provider validates the canonical request,
complete ledger, epoch and parent incarnation before classification. A
successful validation proves that an occupied child PID differs from the
parent PID. Consequently the exact-parent selector cannot select this child.
The original provider then creates its standard NO_ELIGIBLE_CHILD plan.

This representation also preserves nonconsumption: an excluded WAITABLE child
stays WAITABLE and can be selected by a later ordinary or `__WALL` request.
At the maximum registry epoch, exclusion can produce `-ECHILD` without a
consumption increment; selecting a WAITABLE child still receives the original
provider's epoch-headroom refusal.

## Admission and state changes

The raw request retains the original eight-word layout: version, complete
registry epoch, complete parent PID, complete parent incarnation, raw wait4 PID,
raw options, and two zero reserved words. Only the two Linux syscall argument
fields are truncated to 32 bits.

The adapter checks version/reserved fields, illegal options against mask
`0x1ffffff4`, and then `pid_t INT_MIN`. Thus invalid options win with `-EINVAL`
when both errors are present; otherwise INT_MIN gives `-ESRCH`. Supported PID
selectors are `-1` and positive signed32 PIDs. Process-group selectors `0` and
values below `-1` still receive `-EOPNOTSUPP`, including requests that also
carry `__WCLONE`; the ledger contains no PGID information.

All preflight refusals preserve the complete workspace, including any earlier
READY plan. Such a preserved plan is not the result of the refused call.
After admission, the adapter clears READY, stages every canonical request byte,
borrows disjoint request and plan intervals, and calls
`native_task_wait_plan` exactly once. Provider refusals retain the staged
request and zero READY while preserving the remaining plan bytes. Successful
plans retain the original full canonical-request and ledger snapshots.

## Native and Linux qualification

The dedicated runner compiles the new source and the complete original owner
twice with an empty PATH, requiring identical compiler outputs. The ordinary
capacity-24 prelink gate admits two objects, six ABI records and one external
relocation. The runner checks complete object texts, the relocation, combined
metadata and the complete loaded text before and after execution. It applies
the unchanged standalone stack rule to all five exported call graphs:
`3 * (decoded transitive demand + 8) + 4096 <= 65536`.

The byte corpus covers every options combination across four ledger states,
any/exact/unmatched selectors, high register bits, full-width control fields,
malformed inputs, unchanged request/ledger roots, stale epoch/incarnation
refusals, preserved prior workspace bytes and epoch exhaustion. Accessible
allocation canaries and actual read-only input mappings are checked on each
ordinary call. Separate malformed-shape calls use inaccessible payload pages.
Compiled controls omit the clone filter, ignore WALL's override, drop WNOHANG,
or fail to truncate the PID; each passes the ordinary gate and must produce a
detected semantic difference.

The Linux oracle creates one actual `fork` child for each observation and
executes raw x86-64 `wait4`. WAITABLE children are first observed through
`waitid(WEXITED|WNOWAIT)` without consumption. LIVE cases keep the child
blocked on a pipe and use WNOHANG. The oracle checks complete raw PID/options
words, the signed syscall result, and the four-byte status or unchanged
sentinel. It never records an unissued blocking syscall as having returned.
The same raw records and actual parent/child identities are then supplied to
native HIA, and the complete resulting plans are checked against the Linux
observations. The executing host kernel version is recorded; this is a host
Linux comparison, not a new boot of the pinned Linux reference image.

```sh
python3 tests/task_wait4_plan_v2_cases.py
python3 tests/test_task_wait4_plan_v2.py \
  --core-compiler /absolute/toolchains/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/toolchains/disjoint \
  --output /tmp/heptakernel-wait4-options-v2
```

The output directory must be new. `--linux-report` may reuse a previously
completed oracle report; the receipt distinguishes those original Linux calls
from the new HIA calls. `--repository` supports an isolated new-source checkout
using the unchanged original support modules from another checkout.

The root Makefile exposes the complete fresh campaign and then invokes the
independent saved reader. The output path must be new:

```sh
make test-task-wait4-options-v2 \
  HIA_WAIT4_OPTIONS_V2_CORE_COMPILER=/absolute/toolchains/core/native-compiler-rebuilt-2 \
  HIA_WAIT4_OPTIONS_V2_DISJOINT_COMPILER_DIR=/absolute/toolchains/disjoint \
  HIA_WAIT4_OPTIONS_V2_OUTPUT=/absolute/wait4-options-v2
```

`make replay-task-wait4-options-v2 HIA_WAIT4_OPTIONS_V2_OUTPUT=/absolute/wait4-options-v2`
rereads that completed campaign without compiling or executing HIA or issuing
new Linux waits. Both targets use `/usr/bin/python3` by default; override
`HIA_WAIT4_OPTIONS_V2_PYTHON` when selecting another interpreter.

This component performs ordinary planning. Default-runtime routing, actual
task creation and reclamation, blocking/wakeup, user copyout, clone children,
stopped/continued events, multiple parent threads and process-group selection
remain separate integration work. Whole-Linux acceptance remains HOLD.
