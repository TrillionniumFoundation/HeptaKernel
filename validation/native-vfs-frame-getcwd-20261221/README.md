# Fixed-root getcwd frame source checkpoint

The generated frame source and ABI now include the unchanged standalone getcwd
owner and a syscall-79 fallback after the existing metadata selectors. This
checkpoint describes **applied source and checked build inputs**, not executable
frame qualification.

## Verified locally

- Exactly 165,429 source bytes, 75 functions, 405 blocks and 2,351 operation/terminator lines.
- Exact inverse restores the 160,632-byte predecessor and its complete canonical ABI.
- The memory binding pins and runs the prior author against that inverse, and tracks the full frame/getcwd input closure.
- The isolated workflow from `/` passes 591 tests in 24 suites and three read-only author checks.
- The focused author/binding suites contain 26 and 15 tests; the retained metadata-stage suite has 23.
- Candidate and owner/source/ABI/author drift, partial generations, route/borrow changes and inflated execution claims are rejected.

The complete source identities and all workflow outcomes are retained in
[checkpoint.json](checkpoint.json). The fixed-root [frame contract](../../docs/native-vfs-frame-getcwd.md)
specifies the caller preconditions and exact read-only commands. The existing
[standalone native receipt](../native-vfs-getcwd-20261221/native-execution.json)
and [Linux reference](../../docs/getcwd-linux-reference.md) are separate
campaigns; neither is relabeled as execution of this changed frame.

## Open execution boundary

No native compilation, native frame call, guest boot or guest syscall 79 is
credited to this source checkpoint. A fresh frozen runtime build, source-bound
native/guest tests and owned-usercopy qualification are still required.
Mutable/process-specific cwd, chdir, mounts and general path reconstruction
remain outside this fixed-root route. `runtime_qualified=false` and
`full_linux_acceptance=HOLD`.
