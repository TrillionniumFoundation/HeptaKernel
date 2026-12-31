# Low32 CI trigger scope: two exact exclusions

This review changes only the two `paths` lists in
`.github/workflows/native-linux-vfs-entry.yml`. The original `tests/**`
positive pattern remains. The only exclusions are:

- `tests/linux_atomic64_core_native_transport_v1.c`
- `tests/test_linux_atomic64_core_v1.py`

The exclusions follow the positive pattern and are quoted, following
[GitHub's documented ordered path-filter semantics](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#onpushpull_requestpull_request_targetpathspaths-ignore).

## Exact source identities

Reviewed commit: `7a279667820f259ac78cb3d6b448cd160fc1cbe8`.

| Workflow | Bytes | SHA-256 | Git blob |
| --- | ---: | --- | --- |
| Before | 3,854 | `2776dc7ea4219c5afe086b98463c7b69119367ef6a135f9c600720ede2a1a357` | `d2ce7003e0d53b12d0260c17679b5a297967a6b8` |
| After | 4,068 | `97deb395b5c0dfcb2b94db473edba72d1d5bf1c88af9baa2a83d07db55eeb716` | `c2b285d986bd55fe7dbbb2390027856643324b44` |

The complete YAML value outside the two path lists is equal. All original bytes
from `permissions:` onward are equal. Dispatch, push branches, the PR event,
concurrency, runner/container, bootstrap commands, acceptance commands and
artifact upload remain unchanged.

## Dependency evidence

The Make target definitions are in `tools/linux_vfs_entry.mk`, included by
the root Makefile. Both targets depend directly on `check-compiler` and
`build`; their entry points are `tests/test_x86_linux_vfs_entry_snapshot.py`
and `tests/test_guest_native_linux_vfs_entry.py`. The root Makefile contains
241 include directives, so the existing broad `tools/**` filter remains.

The conservative AST import scan covers 60 Python files and has no unresolved
repository-local static imports. It includes imports inside functions and can
therefore overestimate the actual call path. No project module was imported
or executed by this review. Seventy fetched source files were read back and
checked against their original Git blob identities.

The actual frozen-input chain is:

`test_guest_native_linux_vfs_entry.frozen` →
`test_guest_native_raw_file_exec.frozen` →
`test_guest_native_vfs_fcntl_exec.frozen` →
`test_guest_native_vfs_fcntl_syscalls.frozen`.

Its explicit source/fixture names, imported modules, fixed guest-open module
names, and `tests/*guest_open*.py` pattern do not select either excluded file.
The guest driver does copy the entire tests tree into its isolated workspace:
the two excluded files may be copied as transport bytes, but are not imported,
compiled or hashed by this acceptance chain. All other test paths stay covered.

The review also found a pre-existing gap: the frozen/reference validators read
`compatibility/linux-shmem-reference-lock.json` and
`compatibility/linux-source-lock.json`, while the existing workflow filter
only names HIA lock files. That gap is recorded, not modified by this deliberately
limited two-exclusion patch.

## Pure data checks and limits

The actual diff at `72fa160bcc8f7be0b5b1f94a726c903f5ab1e228` matched the
old low32 filter through exactly these two test files. Under the proposed
filter no file in that recorded diff matches. Nineteen positive cases still
match, including both entry points, fixtures, Linux reference C/config, shared
build tools, existing HIA locks, and a future test filename. A mixed atomic64
plus low32 input change still triggers.

These are source/YAML/path checks, not a new GitHub run. There were zero Make,
compiler, native-subject or guest invocations, zero run cancellations and zero
ref updates. This patch neither diagnoses the exact runner-capacity cause nor
claims to resolve all repository CI fan-out.

## Why verify.yml is unchanged

`verify.yml` invokes `tests/test_closure.py` and `tools/check_closure.py`.
`row_ready` calls `evidence_problems` before claimed-status handling;
that code reads and checks files named by `compatibility/coverage.json`,
including files under `validation/`. Blanket validation ignores would drop
real inputs. No blanket docs ignore was proved safe either. The original
`verify.yml` blob remains `5ef61d320a0d0b7b71112fdc2d1c5bdf017c6812`.

The preceding queued/nonexecution diagnosis is preserved separately in
`validation/ci-queued-diagnosis-20261231-a10c/`: its raw-report blob is
`d5e594e94d07f6eefb9d3edd0058a17f1d732be2` and publication-manifest blob is
`453a6e9eb644e1b9c24f52a6953b0a7d409bd7dc`.
