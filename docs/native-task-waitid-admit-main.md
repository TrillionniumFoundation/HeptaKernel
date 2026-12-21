# Waitid scalar admission on the main source line

The independent `native_task_waitid_admit` component was restored from public
commit `a59cad0438a29fcb380fd2cdb0d6ad0a9c95b97b` onto main-source base
`c122653b15555afe3f3281d38356f26429cb137e` and freshly qualified on 2026-12-21.
That local base commit was not published. Its complete tree,
`eb11ed7da072019e1ec271002c9c91a736e46ab1`, is identical to the tree of published
commit `f517688e9daf5514fbe2805065d5632d76d032ba`; both Git tree identities were
read back directly. The original local base remains recorded for provenance.
This is a selective five-file restoration, not a merge of the alternate branch.
The HIA source, ABI, original component document, and native builder retain
their exact public bytes. The host observer has the portability change below.

The source SHA256 remains
`167b7ecd6947926a0de50e2c55d3462fd6dac10bb6a23115f7c1d78bf63a10c8`.
The complete original identities, current observer identity, producer identities,
and local evidence identities are recorded in
[task-waitid-admit-main-20261221.json](../compatibility/evidence/task-waitid-admit-main-20261221.json).
The scalar contract and its pinned Linux references remain in
[native-task-waitid-admit.md](native-task-waitid-admit.md).

## Fresh execution

The current observer passed **1,073 native calls** against its independently
written set-based option/selector oracle and **148 actual host Linux waitid
syscalls** in a dedicated reference process. Every native case retains its
attempt record, full input/output allocation bytes, completed return, and
observed after-bytes before checking expectations. The campaign covers all
combinations of the eight admitted flag bits, individual illegal bits, selector
and signed-ID boundaries, high-register-word aliases, deterministic additional
inputs, and exact root-length admission. Refusals preserve the complete output;
input, allocation tails, and guards are checked on every call.

| Preserved run | Native entries | Host waitid calls | Separate waitpid probes | Result |
| --- | ---: | ---: | ---: | --- |
| `a94-waitid-admit-host-r1` | 1,073 | 0 | 0 | Failed at the unavailable procfs child-list precondition after the native cases passed |
| `a94-waitid-admit-host-r2` | 1,073 | 148 | 2 | PASS with the current observer |
| `a94-waitid-admit-saved-r2` | 0 new | 0 new | 0 new | PASS, authenticating and replaying the saved records |

The first and second attempts remain separate directories. Their counts are not
combined into the qualification count for the current observer. The successful
reference ran on the recorded host Linux release `6.18.64`; it is not an
execution of the pinned Linux source tree. Both child-absence probes returned
ECHILD, and the reference created no children. Guest executions, privileged
operations, and default-runtime waitid executions remain zero.

Two fresh empty-PATH compilations produced identical object bytes. The ordinary
capacity-24 gate admitted one object with one ABI record and no external
relocations. The complete 4,641-byte linked native text was matched to the
original object and checked again before and after the host calls. The object
SHA256 is
`774f11b73ec8e7f52f477ec625e268c0b6b9e97b7aba4bfe7ed569248cae78c7`.

The complete reachable export graph uses 2,920 bytes, or 2,928 bytes including
the incoming return slot. Its unchanged stack policy therefore requires
`3 * 2928 + 4096 = 12880` bytes within the 65,536-byte standalone reservation.
This measurement does not qualify a future syscall callback stack.

## Child-free reference portability

The original observer required `/proc/self/task/<pid>/children`. That optional
procfs file is absent in this executor, so the first reference failed before
issuing any waitid call. The HIA implementation and expected waitid results did
not need a change.

The updated observer invokes `os.waitpid(-1, os.WNOHANG)` immediately before and
after the waitid matrix, only inside the separately launched reference Python
process. Each probe records its phase, arguments, return or errno, and attempted
and completed call counts before asserting ECHILD. A zero return, an actual
child PID, or any other error fails the reference. It does not probe the parent
native-test process. Saved verification checks both complete probe records;
these two host API calls are reported separately from the 148 waitid syscalls.

## Reproduction and integration boundary

The top-level Makefile includes `tools/task_waitid_admit.mk`. Run the standalone
component targets from the repository root:

```sh
make test-native-task-waitid-admit \
  PYTHON=python3 \
  HEPTA_COMPILER=/path/to/locked/core/native-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/path/to/locked/disjoint \
  TASK_WAITID_ADMIT_OUTPUT=build/task-waitid-admit-native \
  TASK_WAITID_ADMIT_TEST_OUTPUT=build/task-waitid-admit-host

make verify-native-task-waitid-admit \
  PYTHON=python3 \
  TASK_WAITID_ADMIT_OUTPUT=build/task-waitid-admit-native \
  TASK_WAITID_ADMIT_TEST_OUTPUT=build/task-waitid-admit-host
```

The build and host targets require fresh output directories. The verification
target reads existing native and host receipts without compiling or invoking
the subject or host-reference campaign again. Its displayed campaign counts
describe the retained execution, not new calls.

The main four-export `task_terminal_wait.hepta` owner, its ABI, and all existing
provider pins are unchanged. No `normal_step` composition or five-export owner
was imported. This component admits and normalizes scalar arguments into a
private 32-byte result; it does not resolve task/PID/pidfd authority, consume an
event, copy siginfo or rusage, sleep or wake tasks, or route default syscall 247
or x32 syscall 529. Full Linux acceptance remains **HOLD**.
