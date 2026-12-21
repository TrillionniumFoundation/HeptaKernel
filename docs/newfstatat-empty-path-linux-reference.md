# Linux newfstatat empty-path reference

`tests/test_newfstatat_empty_path_linux_reference.py` is a bounded, opt-in
reference for `AT_EMPTY_PATH` and `AT_FDCWD`. Its default entrypoint runs the
offline contracts in `tests/test_newfstatat_empty_path_linux_reference_contract.py`.
The offline suite uses synthetic metadata and mocked native operations. It
does not load a libc syscall binding, compile anything, create filesystem
fixtures, run a reference worker, import HIA builders, or boot a guest.

The runner reuses canonical JSON serialization, byte identities, report sealing,
and host identity fields from the existing `test_newfstatat_linux_reference.py`.
It does not import `vfs_newfstatat_support.py`: that module belongs to the HIA
build and admission workflow. The callback-dispatch workflow includes the
default offline entrypoint; it never opts into host reference execution. The
runner does not change the HIA component or grant native or guest credit.

## Run offline

From the repository root:

```sh
python3 -I -S -B tests/test_newfstatat_empty_path_linux_reference.py -v
python3 -I -S -B tests/test_newfstatat_empty_path_linux_reference_contract.py -v
```

The contract file also supports unittest discovery:

```sh
python3 -I -S -B -m unittest discover -s tests -p test_newfstatat_empty_path_linux_reference_contract.py -v
```

All dependencies are Python standard-library modules. Offline results grant
zero Linux reference, HIA Python-model, HIA native, compiler, or guest credit.
Any mocked invocation counters in an individual contract test are synthetic.

## Explicit local Linux execution

To print a JSON report without creating a persistent output file:

```sh
python3 -I -S -B tests/test_newfstatat_empty_path_linux_reference.py --live-reference
```

An optional report path is **create-only**, opened with exclusive `x` mode
before a worker starts. An existing path, including a symlink, is refused.
Its parent directory must already exist; the runner does not create parent
directories, truncate a previous report, or replace a failed report.

```sh
python3 -I -S -B tests/test_newfstatat_empty_path_linux_reference.py --live-reference --report /tmp/newfstatat-empty-reference-run-001.json
```

Choose a fresh filename for each attempt. The same report envelope is also
printed to stdout. Failed campaigns retain observations, error details, and
available worker stdout/stderr. If saving fails, stdout retains the report
with an output error and the command returns failure. A partial output file
is left in place as evidence, never silently replaced.

Only explicit live mode starts a separate Python process, using `-I -S -B`.
The parent keeps its cwd. The worker requires Linux, `x86_64`, 64-bit pointers,
LP64 integer widths, little-endian byte order, and the expected 144-byte
`struct stat` offsets before binding `ctypes.CDLL(None, use_errno=True).syscall`.
The bound syscall number is **262**, with typed number, dirfd, pointer, output,
and flag arguments. No C compiler or generated machine code is involved.

The worker creates a private `TemporaryDirectory` below `/tmp`, writes two
small files exclusively, then opens their descriptors read-only. `target`
is the pathname lookup target; `descriptor` is deliberately a different
inode used as the live regular-file dirfd. It obtains **three setup
`os.fstat` baselines**: the directory and both files. Each successful reference
result must match its selected baseline in device, inode, link count, mode,
uid, gid, rdev, size, block size, blocks, and all three nanosecond timestamps.
The `missing` basename is never created.

The worker temporarily selects its private directory with `fchdir`, duplicates
and closes its own regular-file descriptor to obtain the closed-fd control,
then performs the fixed plan. No runner code opens another descriptor between
closing that control and the last reference call. It restores its original
cwd, closes its descriptors, and removes the fixtures on ordinary completion
or a caught Python failure. This host fixture setup does not imply HIA
supports `chdir`.

## Fixed plan: 22 explicit native interface calls

| Cases | Calls | Required observation |
| --- | ---: | --- |
| cwd and regular fd, empty buffer and leading-NUL buffer | 4 | Selected cwd or descriptor metadata |
| cwd and regular fd, actual NULL pointer | 2 | Selected metadata, or separately recorded `EFAULT` unsupported outcome |
| directory fd, empty path with the flag | 1 | Owned directory metadata; outside the fixed HIA cwd extension |
| closed fd, empty path with the flag | 1 | `EBADF` |
| cwd, regular fd, closed fd; empty path without the flag | 3 | `ENOENT` for all three |
| relative target through cwd, directory fd, regular fd, closed fd | 4 | Two successes, `ENOTDIR`, `EBADF` |
| relative missing pathname through cwd | 1 | `ENOENT` |
| absolute target through regular fd and closed fd | 2 | Target metadata, demonstrating dirfd is ignored |
| absolute missing pathname through closed fd | 1 | `ENOENT` |
| nonempty relative target with `AT_EMPTY_PATH`, through cwd, regular fd, closed fd | 3 | Success, `ENOTDIR`, `EBADF`; the flag does not discard a nonempty pathname |

The leading-NUL input is allocated as `b'\0ignored'` plus a terminator. It is
a valid owned buffer whose C pathname is empty. It is distinct from both
the one-byte terminator allocated for `b''` and an actual NULL pointer.
The report preserves supplied bytes, allocated bytes, C-string bytes,
descriptor values and roles, flags, and expected targets. There are no
arbitrary address, inaccessible output, oversized buffer, crash, exploit,
symlink, mount, permission-bypass, or sensitive-file experiments.

If NULL is supported, the expected distribution is **12 successes and
10 errno returns: five `ENOENT`, three `EBADF`, two `ENOTDIR`**. If both NULL
cases instead return `EFAULT`, the distribution is **10 successes and
12 errno returns**, adding two `EFAULT` outcomes. Those two cases are reported
as `NULL_UNSUPPORTED`, excluded from passed cases, and produce the distinct
overall status `PASS_WITH_NULL_UNSUPPORTED`. Mixed NULL results, wrong errno,
metadata mismatches, other return values, and incomplete campaigns fail.
These distributions describe the plan; they are not a claim that execution
occurred on any particular host.

## Upstream version versus actual host

The [Linux stat(2) documentation](https://man7.org/linux/man-pages/man2/stat.2.html)
documents `AT_EMPTY_PATH` from Linux **2.6.39** and NULL acceptance from
Linux **6.11**. The NULL documentation update is independently identified by
[man-pages commit de7fe14556e77eb0252ea20c88f698edc5fce11c](https://kernel.googlesource.com/pub/scm/docs/man-pages/man-pages/+/de7fe14556e77eb0252ea20c88f698edc5fce11c).
The syscall number and structure follow the Linux x86-64 UAPI; primary
source locations are the [x86-64 syscall table](https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_64.tbl)
and [x86 stat definition](https://github.com/torvalds/linux/blob/master/arch/x86/include/uapi/asm/stat.h).
Those upstream source links are descriptive, not a lock on the running
kernel's source. The runner neither fetches them nor verifies a host source
commit.

Every completed worker report records its actual `os.uname()` kernel release,
kernel build string, architecture, Python version, interpreter path, pointer
width, byte order, and ABI layout. A version string never substitutes for the
two actual NULL observations: vendor backports or execution mediation can
affect behavior. `EFAULT` means NULL was not accepted at the observed interface;
it is not proof of an old upstream kernel build.

This reference is **not Linux 7.3.4 evidence**. The fixed HIA root's source-lock
label is not copied into the host identity. The report explicitly sets
`pinned_linux_7_3_4_evidence` and `host_source_commit_verified` to false.

## Accounting and evidence boundaries

| Counter | Meaning |
| --- | --- |
| `observed_cases`, `python_case_api_attempts` | Case wrapper observations, including Python exceptions |
| `python_os_stat_reference_calls` | Always zero; `os.stat` is not this reference interface |
| `python_os_fstat_setup_attempts/completed` | Separately counted setup API calls, normally three |
| `libc_syscall_attempts` | Attempts to enter the typed native binding |
| `native_newfstatat_reference_calls_completed` | Explicit `libc.syscall(262, ...)` invocations that returned, including errno results |
| `independently_traced_kernel_newfstatat_calls`, `total_process_syscalls` | Unknown (`null`), never inferred from Python or FFI counts |
| HIA Python-model, HIA native, HIA guest and compiler counts | Always zero |

The native count refers only to the fixed case loop. Interpreter startup,
source reads, file setup, Python's `fstat` implementation, report writes and
cleanup can perform additional system calls. They are not instrumented or
credited as reference cases. The trusted libc `syscall` symbol supplies the
direct numbered interface; there is no syscall trace, kernel provenance
attestation, or check for symbol interposition or syscall mediation.

Reports bind the runner and reused reference source bytes before and after a
completed campaign, exact input plan, written fixture content, selected
metadata baselines, and per-call raw stat output bytes. The JSON envelope
reuses `report` and `report_identity`: the identity hashes the canonical
ASCII JSON representation of `report`, not the pretty-printed envelope file.
Hashes identify evidence bytes; they do not authenticate the host.

The report's HIA section declares the fixed immutable root as device **1**,
inode **3**, nlink **2**, mode **040755**, size **96**, block size **4096**,
blocks **0**, with uid/gid/rdev zero. Only the cwd selection shape is being
compared. The private Linux directory has its own actual metadata and is
not expected to equal these HIA values. General directory fds, mutable cwd,
mounts, and directory traversal are not implemented or qualified by this
reference. All HIA runtime claims remain false and full acceptance stays
`HOLD`; a successful Linux reference must not increase HIA completion totals.

## Failure and time bounds

There are no retries and at most 22 planned reference calls. The worker checks
a ten-second budget before each call; that check cannot interrupt a blocked
operation. The parent gives the worker a twenty-second subprocess timeout.
An external kill, timeout, signal, or malformed/unsealed report may prevent
the worker from reporting completed calls or cleaning its private directory.
Such a transport failure preserves available stdout/stderr, reports unknown
execution counts as `null`, and leaves cleanup unknown. It does not report
zero execution or count unobserved cases as passing. An OS error from the
subprocess API also leaves execution unknown because it can occur during
process creation or communication. OS scheduling and a
process stuck in an uninterruptible operation can delay timeout handling.

Exit codes are **0** for `PASS` and `PASS_WITH_NULL_UNSUPPORTED`, **1** for
failure, and **2** for an unsupported host ABI. Always inspect the status and
NULL-support field as well as the exit code. A truncated output file or a
nonzero exit from report delivery is not a completed successful report.
No test here qualifies a full kernel, HIA native integration, or guest runtime.

## Implementation-time local observation

One explicit live campaign was executed on Linux `6.18.64`, kernel build
`#1 SMP Fri Nov 20 00:21:14 UTC 2026`, `x86_64`, little-endian LP64, with
CPython `3.12.16`. Its status was `PASS`: **22 of 22 cases passed**, both
NULL cases succeeded, and all successful metadata matched the independently
collected setup baselines. The observed distribution was 12 successful
returns and 10 expected errors: `ENOENT=5`, `EBADF=3`, `ENOTDIR=2`.

There were exactly **22 explicit returned libc syscall reference invocations**
and **3 completed Python setup fstat API calls**. HIA Python-model, HIA native,
guest, and compiler counts were all zero. No process-wide syscall trace was
collected. The worker reported restored cwd, completed fixture cleanup,
unchanged runtime source inputs, and empty stderr. The default offline
entrypoint and unittest discovery each passed the same **33 offline tests**;
these are not 66 distinct contracts or additional Linux execution evidence.

The initial live report was emitted on stdout only. These identities identify
that initial observation, not a guarantee about another host or a future run:

| Evidence | SHA-256 |
| --- | --- |
| Executed reference runner, 25,917 bytes | `669c1dfb10c5fdd095378e139db09485a170b773872b42107c52a3ac6738daf0` |
| Reused reference source, 25,093 bytes | `9a0523177352c98e72a1a676b43cc87764961b5709fc084da74afcbc4ec3a9aa` |
| Canonical input plan, 7,739 bytes | `9ab5ba8742d9a23c3cb034c02a8d1b8553c93cdfdeb2f1e73639ca915aa2f3ae` |
| Canonical final report value, 26,208 bytes | `46f6301908706b2f942beca641b78aabf70529e4cdbed75007a1d190a4196fc7` |

The report identity includes worker transport metadata and is not the hash of
the pretty-printed stdout envelope. The private pathname and descriptor values
are run-specific, so a new run should have a new input-plan and report identity.

## Retained independent local campaign

A subsequent, separately launched 22-case campaign is retained in
`validation/newfstatat-empty-path-linux-reference-20261221/report.json`, with
its accounting and source identities in that directory's `checkpoint.json`.
It again passed all 22 cases on Linux `6.18.64`, with 12 successful returns,
10 expected errno returns, and three separate setup fstat calls. Its exact
36,212-byte report envelope has SHA-256
`3e8bbd70caa0ef4689031d24c10571a3a632e18754d91922e33e28661303648d`;
the canonical 26,320-byte report value has SHA-256
`e190a1d915b31378e021e2be5ee86188a5388526706d6d08cd488cda32d2847d`.
The two campaigns are not combined into one 44-call run. Both grant zero
HIA model, native, compiler, or guest execution credit, and neither verifies
the pinned Linux `7.3.4` target.
