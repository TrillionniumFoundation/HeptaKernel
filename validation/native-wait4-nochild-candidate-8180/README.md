# wait4 fixed no-child bridge candidate: source package

Status: **SOURCE_ONLY_UNPROMOTED_CANDIDATE**. No HIA compiler, GCC, native fixture,
linked-kernel or guest invocation belongs to this package. The default
`src/x86_vfs_frame_bridge.hepta` remains the original blob
`708348358e4854bbc9d9db8bd04e4dc107337e72`.

The candidate is [a distinct .hepta.in source](../../src/x86_vfs_frame_bridge_wait4_nochild.hepta.in).
The [candidate document](../../docs/native-wait4-nochild-integration-candidate.md)
and [ABI](../../compatibility/x86-vfs-frame-bridge-wait4-nochild-candidate.json)
state the current fixed single-process policy, supported PID/options subset,
error priority, scratch ownership and remaining integration gates.

## Observed source/data checks

- Complete two-context plus appended-body forward/inverse relation to the
  unchanged bridge and two existing planner modules.
- 97 functions / 526 blocks / 2733 operations (3259 including terminators).
  Public API remains two exports and four imports; expected external CALL
  counts remain 2/1/2/1. The expected 1952-byte metadata is source-derived.
- Static source call/frame analysis, including the first draft in history.
  The revised common bridge adds 144 local bytes; this is a source estimate,
  not a new final machine-stack PASS and not inherited old margin.
- Finite fixture source arithmetic: 6056 planned entries, 6000 wait requests,
  18168 whole-root comparisons / 109413752 bytes. Expected final fingerprint
  is `2765538c4cecdad3`; expected stdout is 318 bytes. No C or HIA return is
  represented by these expectations.

The [pinned reference relation](pinned-reference-relation.json) retains the
complete fixed Linux kernel_wait4 body in a clearly named empty-child C model.
The model supplies its own do_wait stub; it is not a real Linux kernel call.
Full upstream files are retained under `upstream/linux/`.

## Execution is a separate future gate

[Execution dependencies](execution-dependencies.json) require the released
853923-byte disjoint compiler, SHA256
`f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`.
The 810457-byte views compiler and 835071-byte subviews compiler are different
profiles. No header rewrite or zero-relocation hash runner substitutes for
this requirement. All six PLT32 records, full linked text and metadata, real
32-object provider composition, separate 90-object final binding and the new
unchanged-policy stack proof remain required before any promotion.

## Preserved history

`history/direct-slice/` keeps the first unexecuted draft and its static
analysis. Its 240-byte common-frame increase motivated moving the new loans
into a private adapter. This was not a compiler or native failure.
`history/reference-wrapper-v1/` keeps the first reference wrapper before its
macro namespace cleanup; the fixed Linux body is unchanged.
The first metadata source-check regular expression, its exact failure and
its precise correction are also preserved. No candidate was invoked by that
source-data failure.

The manifest lists every payload's exact byte count, SHA256 and Git blob
identity. All payload blobs were actually created and fully read back through
Git. This package does not change refs, activate CI or resume any stopped
historical workflow.
