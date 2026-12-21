# Owned-file Linux leading-slash reference

`tests/test_newfstatat_linux_reference.py` provides an opt-in, nonprivileged
functional oracle for the leading-slash change. **Its default mode is a
deterministic offline unittest suite.** Importing the module does not inspect
the host, create fixtures, execute a reference campaign, or import HIA builders.
The offline suite uses synthetic metadata and mocked calls; it creates no
filesystem fixtures and earns no Linux, native HIA, or guest execution credit.

## Offline CI entrypoint

From the repository root, run:

```sh
python3 -I -S -B tests/test_newfstatat_linux_reference.py -v
```

The suite contains **29 offline tests** and also supports unittest discovery:

```sh
python3 -I -S -B -m unittest discover -s tests -p test_newfstatat_linux_reference.py -v
```

No compiler, QEMU, network, extra package, privileges, or Linux-specific
filesystem behavior is required for the default suite. Only the explicit
live mode performs the reference operations. The callback-dispatch offline
workflow runs these 29 tests without enabling the live campaign. Combined
with its existing 302 tests, that workflow contains 331 offline checks;
these counts do not grant native, guest, or Linux-reference execution credit.

## Explicit live campaign

Run on a supported local Linux executor, keeping output outside the checkout:

```sh
output=$(mktemp -d /tmp/heptakernel-nfat-reference.XXXXXX)
timeout 20s python3 -I -S -B tests/test_newfstatat_linux_reference.py --live-reference > "$output/report.json"
printf '%s\n' "$output/report.json"
sha256sum "$output/report.json"
```

The runner creates one private `TemporaryDirectory` under `/tmp`, with two
ordinary regular files: `x` is the lookup target and `dirfd` supplies a live
regular-file descriptor. The `missing` basename is never created. It opens
its own directory descriptor and removes its fixtures on context exit.
Every absolute lookup stays below that owned directory after collapsing
leading slashes; relative lookups use only its own descriptors. It never
changes the working directory or accesses a user-supplied pathname.

The fixed plan contains **36 `os.stat` attempts**, without retries. There is
a ten-second between-call deadline. The outer `timeout` is the wall-time
guard: the Python deadline cannot interrupt an individual blocked filesystem
operation. If externally terminated, stdout may be incomplete and must not
be treated as a successful report. Ordinary Python exceptions retain partial
counts and return failure; unsupported platforms return `UNSUPPORTED` with
zero reference attempts. Exit codes are 0 for `PASS`, 1 for `FAIL`, and 2 for
`UNSUPPORTED`.

| Group | Attempts | Fixed expectation |
| --- | ---: | --- |
| Leading-slash equivalence | 20 | One, two, three, 32, or 64 leading slashes; existing/missing targets; owned directory/regular-file dirfd |
| Relative-dirfd controls | 4 | Directory fd: success or `ENOENT`; regular-file fd: `ENOTDIR` for either basename |
| Exact capture-length distinction | 12 | Absolute paths of 63, 64, and 65 bytes, excluding NUL; existing/missing targets; both dirfds |

A matching complete campaign has **17 successful stat results and 19
expected `OSError` results: 17 `ENOENT`, two `ENOTDIR`**. Those are expected
counts, not an assertion that a campaign has run. The live report counts
actual attempts, successful returns, errno results, other exceptions,
passed/failed comparisons, and unexecuted cases separately. Two additional
setup `os.fstat` calls obtain identities of the created regular files; these
are not counted among the 36 pathname-reference attempts.

Positive results must equal the target's setup identity in device, inode,
mode, link count, uid, gid, size, mtime-nanoseconds, and ctime-nanoseconds.
The regular-file descriptor references the *other* owned file, so absolute
success cannot be confused with returning metadata for that descriptor.
Relative missing-file `ENOTDIR` also checks directory-type error precedence.

## The finite HIA boundary is not a Linux limit

HIA's retained capture scans at most 64 bytes **including the terminating
NUL**. All leading slash bytes count. A 63-byte pathname therefore fits this
capture arithmetic; a 64- or 65-byte pathname does not. The oracle constructs
exact-length absolute paths by adjusting only their leading slash count.
Linux is expected to keep returning the same regular-file metadata or
`ENOENT`, rather than impose HIA's smaller capture budget.

This is deliberately a **length-only comparison**, not a HIA execution or
full acceptance model. The owned Linux paths necessarily include the `/tmp`
directory hierarchy; they are not members of HIA's resident single-component
namespace. A pathname fitting the capture budget does not prove HIA accepts
its syntax, namespace, descriptors, flags, or state. Neither this runner nor
its offline tests performs NULL or `AT_EMPTY_PATH` experiments.

## Report schema and identities

Stdout is a JSON envelope with `report` and `report_identity`. The report's
schema is `heptakernel.newfstatat-linux-functional-reference.v1` and includes:

- Actual `os.uname()` system, kernel release, kernel build/version, and
  architecture, plus Python version/implementation and process pointer bits.
- SHA-256 and byte length of the runner before and after execution, with a
  required unchanged-source check, and the canonical case-plan identity.
- Owned fixture identities, exact pathname bytes encoded as hex, descriptor
  roles, requested errno expectations, observed metadata/errors, and counts.
- An explicit `CURRENT_HOST_LINUX_FUNCTIONAL_REFERENCE_ONLY` scope with no
  pinned Linux 7.3.4, HIA-native, HIA-guest, or full-Linux acceptance credit.

`report_identity` hashes only the `report` value serialized as ASCII JSON
with sorted keys, compact separators, and no trailing newline. It is not
the SHA-256 of the pretty-printed envelope file; `sha256sum report.json`
provides that separate artifact identity. Hashes bind evidence bytes, not
claims of authenticity or proof of kernel dispatch.

`os.stat(..., dir_fd=...)` supplies the needed pathname semantics without
invalid pointers or a raw-syscall shim. **The report measures Python API
attempts, not traced `newfstatat` syscall invocations.** Python/libc may select
a different kernel stat entrypoint on another architecture or build. There
is no raw stat-structure layout check, pinned-kernel equivalence proof,
symlink/flag coverage, general POSIX qualification, or HIA runtime claim.
The host version must always accompany this evidence; a PASS cannot be
relabeled as the pinned Linux 7.3.4 reference or added to HIA execution totals.
