# Fixed-root getcwd owned-frame candidate

`native_disk_init_getcwd_owned_frame` is an additive ordinary-HIA coordinator,
not a replacement for the default disk-init runtime. It preserves the complete
existing owned-usercopy frontend behind a private entry and delegates every
non-79 syscall to that predecessor. The independent export allows compilation,
provider admission and guest qualification before changing the default graph.

## Request and result path

The wrapper checks all root shapes before reading data, then checks process
state and uses the original frame adapter. Only the syscall-number low word is
masked; the destination and size remain full-width values. Size zero or one
returns ERANGE before any destination classification or planner call.

For a destination in the existing legacy window, the wrapper calls the exact
standalone getcwd owner. That owner validates the complete two-byte interval
before writing `/\0`. For an owned destination, the wrapper stages those two
bytes privately, restores the saved destination after ending both loans, and
requests a checked **two-byte** copy plan. The capacity supplied by the caller
is never used as a copy length. The usercopy planner and transfer endpoints are
unchanged external providers, not Python replacements or new raw intrinsics.

The wrapper requires exactly two planned bytes before calling the original
checked transfer endpoint, and exactly two copied bytes before publishing raw
length 2. A short plan returns EFAULT without invoking transfer; an oversized
plan or inconsistent transfer result returns EIO. Known planner errno values
remain full-width. This does not promise rollback after a provider has made a
partial write, nor does it add general page-fault recovery.

All non-result frame bytes, unrelated user bytes and retained context regions
follow the existing contracts. The owner/mapping lifetime, aliasing, alignment,
identity mapping, CR3 and IF/DF preconditions of the original providers remain
mandatory. The current directory is still the immutable resident root `/`.

## Source binding and qualification

The author pins the entire predecessor frontend, standalone getcwd owner,
usercopy planner and transfer sources. Exact inversion recovers the complete
predecessor. The source and ABI are generated only through `apply_patch` and
`--check` does not write either file. Optimization cannot bypass the explicit
author checks.

The dedicated offline workflow runs:

```bash
python3 -I -S -B tools/author_disk_init_getcwd_owned_frame.py --check
python3 -I -S -B tests/test_disk_init_getcwd_owned_frame_contract.py
```

The 23-test suite compares complete roots and exercises precedence, high-width
inputs, two-byte staging, predecessor delegation, loan lifetime and mutations.
Its interpreter stops at real external-provider boundaries; it does not inject
provider results and describe them as an end-to-end owned copy. Source-block
tests for post-provider result handling are separate finite checks.

Source/oracle results do not establish native compilation, native prelink
admission, actual owned copies or guest execution. The default runtime graph
is unchanged. The next acceptance steps are exact-source compilation, checked
provider composition, negative ownership/mapping cases and a real guest
syscall/result-publication campaign. Mutable cwd, mounts, chdir, unreachable
directories and complete Linux behavior remain open.

See the [candidate checkpoint](../validation/disk-init-getcwd-owned-frame-20261221/README.md).
`runtime_qualified=false`, `default_runtime_integrated=false` and
`full_linux_acceptance=HOLD` remain explicit.
