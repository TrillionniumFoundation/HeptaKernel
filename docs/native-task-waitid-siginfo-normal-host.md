# Ordinary normal waitid siginfo formatter: host and CI entry points

This entry binds the six formatter sources published in HeptaKernel commit
`76fa80e31ca04d70252a16e4bed831bb9a3bd861`. It exposes the existing formatter
author, preparation, native builder, native verifier, guarded host campaign and
saved verifier through independent Make targets. The formatter HIA, ABI, author,
builder, host harness and component document are unchanged.

The campaign uses complete, owned, stable buffers. Its context, normal-step
result and siginfo destination have the complete allocated extents required by
the component ABI. All reads, declared lengths and mutations remain subject to
that ABI. A successful formatting operation writes six four-byte fields, keeps
the other 104 siginfo bytes, and keeps both read roots. Refusals retain the
complete 128-byte destination. This entry does not extend those component
properties to task authority, real user addresses, copyout faults, concurrency
or a live waitid syscall.

## Independent Make targets

The fragment is `tools/task_waitid_siginfo_normal.mk`. Each target invokes one
existing command and has no prerequisites. In particular, prepare does not
build a compiler; either verify target does not build or execute a formatter;
and the host target requires an already created native report. Run the targets
from the repository root after selecting the appropriate output paths.

| Target | Existing operation | Required input or output |
| --- | --- | --- |
| `check-task-waitid-siginfo-normal-source` | Reproduce and compare the formatter HIA bytes | Frozen formatter HIA and author |
| `prepare-task-waitid-siginfo-normal` | Produce the deterministic baseline inventory and preserve its source inputs | Fresh preparation output directory |
| `build-task-waitid-siginfo-normal-native` | Compile the formatter, admit and link its complete object, bind full text and measure the complete ordinary export stack | Existing locked core and disjoint compilers; fresh native output |
| `verify-task-waitid-siginfo-normal-native` | Recheck an existing complete native build and its original files | Existing native report |
| `test-task-waitid-siginfo-normal` | Run the baseline guarded formatter campaign and its source controls | Existing native report; fresh host output |
| `verify-task-waitid-siginfo-normal-saved` | Reconstruct and compare the original saved observations | Existing host report and all original artifacts |

The six commands, in the usual explicit order, are:

```sh
make check-task-waitid-siginfo-normal-source
make prepare-task-waitid-siginfo-normal
make build-task-waitid-siginfo-normal-native
make verify-task-waitid-siginfo-normal-native
make test-task-waitid-siginfo-normal
make verify-task-waitid-siginfo-normal-saved
```

An individual target can also be invoked with
`make -f tools/task_waitid_siginfo_normal.mk TARGET` before a branch includes the
fragment in its root Makefile. There is no aggregate target that silently runs
the sequence. A fresh output directory is required by the existing preparation,
build and host programs; rerunning those commands against an existing output
does not replace the old evidence.

| Make variable | Default |
| --- | --- |
| `TASK_WAITID_SIGINFO_NORMAL_PYTHON` | `python3.12` |
| `TASK_WAITID_SIGINFO_NORMAL_CORE_COMPILER` | `build/core-compiler/native-compiler` |
| `TASK_WAITID_SIGINFO_NORMAL_DISJOINT_COMPILER_DIR` | `build/link-disjoint-compiler` |
| `TASK_WAITID_SIGINFO_NORMAL_PREPARED_OUTPUT` | `build/task-waitid-siginfo-normal-prepared` |
| `TASK_WAITID_SIGINFO_NORMAL_NATIVE_OUTPUT` | `build/task-waitid-siginfo-normal-native` |
| `TASK_WAITID_SIGINFO_NORMAL_NATIVE_REPORT` | `$(TASK_WAITID_SIGINFO_NORMAL_NATIVE_OUTPUT)/report.json` |
| `TASK_WAITID_SIGINFO_NORMAL_HOST_OUTPUT` | `build/task-waitid-siginfo-normal-host` |
| `TASK_WAITID_SIGINFO_NORMAL_HOST_REPORT` | `$(TASK_WAITID_SIGINFO_NORMAL_HOST_OUTPUT)/report.json` |

Each executable or path variable occupies one quoted shell argument. The
Python variable is one executable path, not an executable plus flags. For
example, an absolute Python path and output paths containing spaces can be
passed as complete Make assignment arguments. Every Python invocation uses
`-I -S -B`; qualification requires assertions to remain enabled.

## Frozen inputs and producer identity

The workflow is
`.github/workflows/native-hia-task-waitid-siginfo-normal.yml`. Its initial source
gate verifies the following published files by byte length, SHA-256 and Git
blob identity. The workflow contains the complete expected values.

| Published path | Bytes | Git blob |
| --- | ---: | --- |
| `src/task_waitid_siginfo_normal.hepta` | 17060 | `af30fcc1063dab49c824512259152c631be8d7c0` |
| `compatibility/task-waitid-siginfo-normal-abi.json` | 12144 | `bbe928a51521ea6bfefb2e43078172aa2a40c9c0` |
| `tools/author_task_waitid_siginfo_normal.py` | 21650 | `2a33a1395ac0dd19886a414a975130157edb0f9a` |
| `docs/native-task-waitid-siginfo-normal.md` | 11383 | `102ea1bbc41e2f4b9ab83bd1eacef52f15980888` |
| `tests/task_waitid_siginfo_normal_build_support.py` | 19309 | `295814f16232e94b6dc6d815b572b564b2c8f336` |
| `tests/test_task_waitid_siginfo_normal.py` | 53450 | `260ccfafa798636e636902a0c0a7d72ac88d52a6` |

The gate asks the frozen builder for its actual dependency closure. It preserves
every consumed source, plus this document, the workflow, fragment and current
branch Makefile, under the source-state directory. It verifies each file
against the checked out Git blob. The closure size is measured from that
builder; an unrelated superset size is not used as an acceptance condition.
The root commit must equal `GITHUB_SHA`, and tracked source changes or
unignored additional files fail the initial and final repository checks.

The producer repositories remain at the existing Hepta revisions:

| Source | Fixed revision |
| --- | --- |
| Core producer at `.toolchain/hepta-core` | `f33d8da316de8fdf27b504371f1a5310997ff548` |
| Kernel producer at `.toolchain/hepta-kernel` | `565ee9bb13c06e6aaf748611747617379b76c4c2` |

The workflow materializes only the pinned bootstrap support files already
declared by those revisions. It runs the existing core, kernel and disjoint
bootstrap commands with their original lock checks. It does not regenerate or
replace the checked in producer locks. Both Hepta revisions and tracked file
contents are checked again after the campaign and at final acceptance.

The CI distribution base is `ubuntu:24.04` on an `ubuntu-24.04` runner. The
Python line is explicitly CPython 3.12. The gate records the actual patch
version, full version string, resolved executable bytes and SHA-256; a
distribution name is not evidence of the same Python executable as any other
host. It records the actual execution host `uname` and the resolved identities
of Python, GCC, ld, objdump, Make and timeout. Final checks compare those
original identities again. The native builder and host reports retain their
own compiler and decoder bindings as well.

## Baseline acceptance

The sole campaign selected here is the existing ordinary formatter baseline:
1400 attempted, returned and verified entries, consisting of 1376 model cases
and 24 entries compiled from source controls. The 24 source controls require
48 formatter-control compiler invocations. The original production formatter
is compiled twice for identical output. These counts do not include the
separate producer bootstrap or admission-tool compilation work.

There are 3720 retained root allocations and 480 actual address reuse
obligations. The destination root is reused 160 times without host reset;
320 read-input refreshes are explicit and replayed. The baseline inventory
accounts for 537600 payload bytes and 537600 guard bytes per observed side;
the before-and-after payload total is 1075200 bytes. Saved verification
reconstructs complete roots, both read inputs, all destination bytes, guards,
oversized allocation tails, address continuity and the original attempt/return
journal. A count alone cannot satisfy the verifier.

The ordinary formatter graph must contain one native object, one ABI record,
no external relocations, one complete ordinary export, and 352 metadata bytes.
The object and linked image must have the complete unchanged formatter text;
the check is not limited to the exported function's first bytes. The builder
measures the actual complete export call graph from the linked image. Its
required ordinary stack is `3 * (export_stack_bytes + 8) + 4096`, bounded by
the fixed 65536-byte reservation. The workflow takes the measured value from
this build, rather than accepting a historical stack value. This is the
standalone ordinary component bound; a live syscall stack proof is separate.

Preparation has zero formatter attempts, returns and compiler invocations.
Native verification rechecks the existing object and stack. Saved verification
must add zero formatter entries, compiler invocations, normal-step entries,
Linux wait syscalls and guest executions. Final CI acceptance reruns the
existing native and saved verifiers, checks all preserved source copies,
validates the exact baseline inventory and compares the original receipts.
Only that completed acceptance writes a CI report with `status: PASS`.

No target or workflow step supplies the host's optional
`--normal-linux-comparison-report` argument. A previous partial Linux
comparison, a saved normal-step trace or a successful source-only check cannot
replace this baseline campaign. The workflow does not execute a Linux
reference helper or claim that a pinned kernel was booted.

## Failure evidence and run limits

The workflow's command wrapper records a start marker, original stdout,
original stderr and the exact process exit status for source binding, author
check, preparation, each bootstrap, native build, native verification, host,
saved verification, final observation and acceptance. GNU timeout bounds the
commands and allows 30 seconds after TERM before KILL. The host command has a
10800-second limit and a 185-minute step allowance; saved verification has an
1800-second command limit and a 31-minute step allowance. The overall job has
an absolute 360-minute deadline. GitHub's [workflow syntax reference](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#jobsjob_idtimeout-minutes)
defines the job timeout, and its [Actions limits](https://docs.github.com/en/actions/reference/limits)
currently limit a GitHub-hosted job to six hours. These official limits were
checked on 2026-12-17; they are not a guarantee of available execution time.

| Budget group | Declared limit |
| --- | ---: |
| Install distribution tools and Python | 8 minutes |
| Three checkouts | 2 minutes each, 6 total |
| Git trust setup | 1 minute |
| Materialize declared pinned support files | 3 minutes |
| Twelve wrapped commands, including host, saved replay and acceptance | 19140 seconds, 319 minutes total |
| TERM-to-KILL allowance for those twelve commands | At most 360 seconds, 6 minutes total |
| Artifact upload | 10 minutes |
| Arithmetic allowance for wrappers, runner setup and action cleanup | 7 minutes |
| Absolute job deadline | 360 minutes |

The command-budget calculation is `319 + 6 + 8 + 6 + 1 + 3 + 10 = 353`
minutes, leaving seven minutes under the absolute deadline. Individual step
timeouts provide rounding and wrapper room and sum to 363 minutes; that sum
does not extend the job deadline. Container startup, external downloads,
action cleanup and upload throughput are not deterministic. The job cannot
guarantee completion after every stage consumes its individual maximum. No
validation operation is omitted to satisfy the time budget, and a timeout
retains failure status even when a preceding stage passed.

The always-run final observation checks the original source bytes and tool
identities even after a preceding ordinary command fails. It captures the
host report's actual attempts, returns, verified entries and completed control
compilations. If the host was never started, it records `NOT_STARTED` with
zero counts. If it was started but its report cannot be read, it records
`UNOBSERVED` with null counts and the read error. It never substitutes zero
for an unknown attempted execution. A final source result of
`SOURCE_UNCHANGED` describes source integrity, not campaign success.

The upload step runs after ordinary success or failure and retains the
original producer outputs, all command streams and exit receipts, preserved
sources, prepared inventory, full native artifacts and guarded host evidence.
A command timeout, interrupted host campaign, missing receipt, incomplete
saved replay or failed identity check cannot produce a passing CI acceptance
report. Hard runner termination or overall job cancellation can prevent an
always-run step from finishing; existing local files are evidence only when
they were actually retained.

## Branch-specific Make integration

Only the following 45 bytes are appended to a verified branch Makefile:

```make

include tools/task_waitid_siginfo_normal.mk
```

The owner baseline is Git blob
`09c744b4b73b820d483898f9dcb5b794a8615c31` (265174 bytes). Its exact appended
candidate is `d263672e5d4a86c6046fbecd47285c3192692e7f` (265219 bytes).
The integration baseline is
`f8d24e45d1d622f60b27d0c9b3a462ff41797402` (265209 bytes). Its exact appended
candidate is `6e7d592054d2c766eb4f34175bc25aeb1ba72f40` (265254 bytes).
Both retain the normal-step and Linux-reference includes already present.
The integration variant also retains its original admission include. Each
patch is tied to its own complete base identity; the owner Makefile must not
replace the integration Makefile. If the branch advances, first preserve its
new baseline and apply only the missing include, then record the new identity.

## Qualification boundary

This entry source can be reviewed with Python AST parsing, YAML parsing,
`bash -n`, exact byte comparisons and Make dry-runs. Those checks do not run
the CI workflow or confer native qualification. A real workflow run must
produce and retain its own native, host, saved and final acceptance reports.
Its result applies to the actual sources, tool identities and execution host
recorded by that run.

This work keeps runtime, default waitid, default x32 waitid, usercopy, fault
behavior, siginfo user-pointer, UID authority and task authority qualification
false. Full Linux acceptance remains `HOLD`. The separate normal-step and
formatter composition candidate is not selected by these targets and does
not inherit this formatter's qualification.
