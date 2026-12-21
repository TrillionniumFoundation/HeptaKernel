# Native waitid scalar admission

`native_task_waitid_admit(raw: readbuf[24], output: mutbuf[32]) -> u64`
implements the scalar admission at the start of pinned Linux
[`kernel_waitid_prepare`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c).
It uses the existing released disjoint HIA profile and has no imports,
privileged instructions or provider calls.

## Raw arguments and Linux rules

The input is three complete little-endian u64 register words: `which`,
`upid`, and `options`. The Linux syscall declaration uses `int`, `pid_t`,
and `int`; this x86-64 boundary normalizes all three to their low 32 bits.
The control words carry no current-task, parent, PID-namespace or fd authority.

The allowed option bits are `0xe100000f`, with at least one of
WEXITED, WSTOPPED or WCONTINUED (`0xe`) required. The exact definitions come
from the fixed [wait UAPI](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/wait.h).
The order is options, event bits, selector, then selector-specific PID checks.

| Selector | Scalar rule | Canonical ID |
|---|---|---|
| P_ALL (0) | Any raw ID is ignored | 0 |
| P_PID (1) | Signed low-32 ID must be positive | Zero-extended low 32 bits |
| P_PGID (2) | Signed low-32 ID must be nonnegative | Zero-extended low 32 bits, including 0 |
| P_PIDFD (3) | Signed low-32 ID must be nonnegative | Zero-extended descriptor word, including 0 |
| Any other low-32 selector | EINVAL | No output written |

P_PGID with ID 0 requires a later current-process-group lookup. P_PIDFD
requires a later descriptor lookup, including errors from that lookup and
O_NONBLOCK handling. This component preserves explicit flags and does not
invent descriptor state or add WNOHANG on its own.

## Private output and refusal

The output is four u64 words: version 1, normalized selector, canonical ID,
and normalized explicit options. All root lengths are checked as full
`usize` before any payload read. Every refusal returns wrapped `-EINVAL`
and preserves the entire output root. All scalar checks finish before the
first output write; the version is written after the other three words.

A zero return admits these scalar values only. It does not report a successful
Linux waitid syscall. The output is a private ordinary buffer: current-call
return status controls consumption, and the version word provides no
concurrent publication or stale-result authority. Both complete roots must
be allocated and physically disjoint, as required by the released ABI.

## Qualification and remaining integration

The builder compiles the complete HIA source twice with empty PATH, checks
its sole ABI record and full object text, runs the unchanged capacity-24
ordinary native gate, and checks the linked complete text and standalone
stack graph. The host campaign uses fully allocated guarded buffers and
normal returns. It saves actual before/after bytes and return values before
checking expectations, then independently replays the saved data.

The test also invokes the actual host Linux waitid syscall in a separate
child-free reference process. That reference records its real kernel release.
It checks scalar rejection cases and raw high-bit aliases; it is not a new
execution of the pinned Linux 7.3.4 image. Successful scalar admission is
kept separate from later PID lookup, child selection, pidfd errors and
blocking behavior.

PID resolution, namespace and task authority, event selection, WNOWAIT
consumption semantics, sleep/wake, signal/restart behavior, siginfo/rusage
copyout and default syscall 247/x32 529 routes remain integration work.
The original terminal/wait owner and raw wait4 planner remain unchanged.
Full Linux acceptance stays **HOLD**. Native execution results are reported
only by the saved build and host-campaign receipts.

```sh
python3 -I -B tests/task_waitid_admit_build_support.py --core-compiler <compiler> --disjoint-compiler-dir <directory> --output <fresh-native-directory>
python3 -I -B tests/test_task_waitid_admit.py --native-report <fresh-native-directory>/report.json --output <fresh-host-directory>
python3 -I -B tests/test_task_waitid_admit.py --verify-only <fresh-host-directory>/report.json
```
