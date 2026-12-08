# Native single-call dup2 and dup3

`src/x86_vfs_replace_syscalls.hepta` closes the saved-register adapter gap for
`dup2` and `dup3`. One native HIA call decodes the saved request, validates the
canonical ownership graph, plans replacement, publishes the descriptor and
sidecar, adjusts OFD references, and returns a normalized reply. It compiles
with the unchanged locked Core v8 compiler. This page records the adapter's
host qualification. Subsequent integration has separate evidence in the
[unified native router](native-linux-vfs-replacement.md) and
[actual-exec replacement guest](native-vfs-unified-replace.md); those later
campaigns retain their own source and object identities. Full Linux acceptance
remains `HOLD`.

## Interface and ownership

```text
vfs_replace_syscalls(readbuf saved128, mutbuf reply96, mutbuf state8992) -> u32
```

The three views are independent real roots. The request is immutable. A handled
call returns transport status 0; `reply[0:8]` contains the complete little-endian
64-bit result or two's-complement errno and the remaining 88 bytes are zero.
Wrong view lengths or a syscall number other than exactly 33 or 292 return
transport status 1 without modifying any view. This entry does not normalize
the high 32 bits of the syscall number. A Linux-number router must apply its
separately qualified normalization before calling it.

The saved request uses the existing raw-frame layout: number at byte 0, oldfd at
24, newfd at 32, and flags at 40. Descriptors are narrowed to unsigned 32 bits;
dup3 flags use their low 32 bits. Dup2 ignores the flags register. The native
test also provides 32 real bytes after the 8992-byte state prefix, as in the
9024-byte I/O owner layout, and checks all 32 bytes after every adapter call.
Passing length 9024 directly is rejected. The subsequent unified router derives
a checked 8992-byte subview and ends its loan before reading the full reply;
all mutable roots must still be independently valid and disjoint.

`tests/vfs_replace_syscall_support.py:binding()` checks the complete appended
owner closure against `src/vfs_open_owner.hepta` SHA-256
`b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8`.
Nineteen functions, including graph validation, replacement planning, version
checks, reference updates, and final-reference reclamation, are preserved
exactly apart from symbol renaming. The original request reader is renamed
`rp_saved_at`. A separate HIA accessor maps the planner's logical request
offsets to the saved registers; no temporary request view is forged.

The sole change inside the reused publisher replaces its two copies from an
external staged descriptor table with a call to `rp_publish_descriptor`. That
new HIA helper writes the six validated descriptor/sidecar words from the plan
and the current source mode. The original same-fd branch, same-OFD branch, and
complete reference/release blocks remain unchanged. The original owner and
descriptor-table primitive are still separately compiled and executed as the
three-stage comparison. No old provider body, toolchain lock, or old fixture
is edited.

The state is exclusively owned for the entire call. The adapter does not claim
Linux file-table concurrency, RCU, racing reserved slots, `EBUSY`, close errors,
or synchronization with another CPU. Those are outside the existing bounded
owner model.

## Exact Linux source basis

The retained review source is
`validation/native-vfs-replace-syscalls-20261208/pinned-linux-file.c`, fetched
from the repository's locked Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its complete 40,340 bytes have SHA-256
`4d06c4c911801f19846fb1e155c3eb90522c80dbc657f15212a8f7947cbeaca1` and Git blob
`628ca07dc4b179db98f0ac6e9f6d60dd7f3c5d3b`. The blob matches the exact-commit
GitHub file response. The harness verifies both digests and the source lock
before execution.

[`fs/file.c` at that commit](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/file.c)
defines `ksys_dup3`, `SYSCALL_DEFINE3(dup3)`, and `SYSCALL_DEFINE2(dup2)` at
lines 1423–1479; `do_dup2` is at lines 1292–1343. The checked behavior is:

| Case | Result and state |
| --- | --- |
| Dup3 flags contain bits other than `O_CLOEXEC` | `EINVAL`, before fd lookup or limit checking |
| Dup3 narrowed oldfd equals narrowed newfd | `EINVAL`, including invalid equal descriptors |
| Newfd is outside the descriptor limit | `EBADF` |
| Source is not open | `EBADF`, target remains intact |
| Dup2 same valid fd | Returns that fd, preserving close-on-exec and all owner bytes |
| Dup2 distinct target | Target aliases the source OFD and clears target close-on-exec |
| Dup3 distinct target | Target aliases the source OFD and uses only the requested close-on-exec value |
| Replacing a descriptor already on the same OFD | Descriptor generation/flags change; shared cursor and OFD reference/version fields remain intact |
| Replacing the old target's final reference | Its OFD fields are reclaimed; inode contents remain intact |

Argument-only `EINVAL` and out-of-range `EBADF` are resolved before canonical
graph validation; protected-memory checks prove these branches do not touch
state. Valid arguments with a malformed owner graph return `EIO` without
publishing state. The existing finite generation budgets still return
`EOVERFLOW` before any mutation. These generation budgets are HeptaKernel
owner limits, not additional Linux syscall promises.

## Native evidence

Run the qualification with the existing locked compiler:

```sh
make test-vfs-replace-syscalls \
  HEPTA_COMPILER=/path/to/native-compiler \
  NATIVE_VFS_REPLACE_HOST_OUTPUT=/new/output/directory
```

`NATIVE_VFS_REPLACE_LINUX_SOURCE` can point to another copy of the exact pinned
file. Its digest must still match; the test does not accept a substitute Linux
version. The new CI workflow reproduces the Core compiler from its locked
upstream commit using a sparse source checkout, then runs this same Make target.
Local workflow syntax checks do not constitute a remote CI run.

The final local Make run records the following checks:

| Check | Evidence |
| --- | --- |
| Directed native calls | 7,427, including all 256 FD occupancy patterns with independent and shared OFDs, raw high-bit arguments, errno precedence, exact version boundaries, owner corruption, unsupported numbers, and exact view shapes |
| Independent model expectations | 7,229 directed cases; malformed graph cases use the separately compiled original validator |
| Persistent mixed operations | 399 operations, including 125 single-call replacements, open, close, dup, seek, descriptor flags, sequential/positional I/O and truncate |
| Actual Linux differential sequence | The same 399 operations in one child with real `RLIMIT_NOFILE=8`, identical descriptor numbers, and 9,576 additional cursor/descriptor-flag/access-mode observations |
| Protected memory | 41 calls: 20 exact-start/end guards, 4 read-only OFD/inode suffix cases, and 17 inaccessible shape/number/argument preflights |
| Compiled error controls | 14 native variants that return normally and are detected by reply or complete-state differences |

The real Linux host reports release `6.18.64`; this is not an execution of the
pinned source kernel. Every Linux step compares the full native state against
the independent graph model, both complete real files and lengths against the
inode model, the complete user buffer, and all eight fd slots. `F_GETFL`
comparison observes access mode and `O_APPEND`; platform-specific extra status
flags are not asserted. Existing open/I/O/truncate operations retain their
original native staged ABI, with their native output copied into the same
persistent state root. Only the replacement path is qualified here as the new
single-call adapter. No model output is copied into the native state.

Every source compiles twice with `PATH` empty. The suite validates the locked
compiler, requires zero unresolved symbols, seals the compiler-produced object
bytes with all four Linux memfd seals, and supplies those descriptors directly
to the linker. It extracts the original text from the same sealed object,
checks identical shared-library text, and reads back the complete loaded native
text at `f0`. The final report rechecks every recorded object hash and every
frozen source input. Request bytes, both surrounding canaries, complete replies,
complete states, and the extra pin32 are checked on each ordinary adapter call.

The error controls cover wrong target register selection, full-width argument
handling in both preflight and planner, dup3 becoming dup2, missing generation,
object, flags or reference updates, failure to clear the last OFD cursor,
unnecessary same-OFD version changes, ignored version exhaustion, skipped graph
validation, and a write to the last inode byte. Each source diff, actual native
object, normal return, exact reply and state differences, and binary before/
after evidence is retained. The controls do not use hand-authored target code.

## Retained runs and limits

The archived r1 report is `FAIL`: its new test incorrectly used
`field.endswith('fd')`, which also matched the test label `source-ofd`. That
modified an FD generation while expecting an invalid OFD generation. R2
corrected the test label match to `'-fd'` and completed all checks. The final
Make run uses the committed pinned source fixture. The production HIA source
was unchanged across these runs; original failures and frozen test inputs are
retained in the archive.

This batch provides a reusable Core producer and qualified state transition.
It does not itself add the producer to the shared imported router, remove the
remaining assembly guest transport, or close full Linux, driver, filesystem,
network, scheduler, or multicore acceptance.
