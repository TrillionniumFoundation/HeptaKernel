# HIA TLS SET runtime candidate

This increment adds the HIA TLS SET graph to the preserved 97-object disk-init
runtime. The candidate links 103 original native objects and routes syscall
158, ARCH_SET_GS (4097) and ARCH_SET_FS (4098), through the current task's
snapshot, owner, canonical plan and original privileged SET terminal.

**Native component validation and both complete static ELF links have passed.
The fresh full runtime build and the complete runtime/guest matrix are still
in progress.** This candidate does not mark full Linux acceptance complete.
The implementation and its exact validation state are recorded in
[candidate-delivery.json](candidate-delivery.json).

## Behavior and source changes

The actual syscall callback samples active kernel GS in a separately compiled
HIA leaf and passes its complete 64-bit value to the authorization entry.
Authorization binds the original process lifecycle and GS descriptor, refreshes
only the current owner's 32-byte snapshot cache, and grants one consumed token.
The TLS frame coordinator returns either the handled result to the original
callback finish or control to the original VFS frame bridge. The full-width
control result and every assembly argument byte are checked in both ELF views.

The six added objects are the coordinator, owner, unchanged planner, original
snapshot provider, original SET terminal and active-GS leaf. The five typed
objects pass the unchanged released TLS graph gate with 22 records and
9 cross-object calls. The independent scalar leaf reads one permitted MSR and
performs no hardware write or SWAPGS.

The complete linker binding reads all 103 objects, binds every original text
and every ordered metadata section, rejects undeclared tails and exports, and
keeps the earlier boot-call metadata owners. A 1024-byte TLS root fits before
the unchanged kernel end at 0x4d2000. The static image has 39 native call sites.
The static complete syscall-stack proof has passed; full build readback and guest observations remain required.

## Observed execution

| Campaign | Actual result |
| --- | --- |
| Original owner lifecycle | 7,733 native calls passed |
| Fresh user snapshot acceptance | 3,965 native entries; 3,961 normal returns and 4 controlled faults |
| Original SET compatibility with the new owner | 236 native calls passed; 5 objects, 19 records, 8 relocations |
| Fresh six-object component in the current source checkout | Build and independent verification passed |
| Complete static 103-object ELF64 and ELF32 links | Both metadata/text bindings, physical layout, 39 calls and TLS transport passed |
| Raw ABI refusal controls | 18 actual rejected controls |
| Independent user-program oracle | Both programs assembled; all 68 complete TLS-state predictions agreed |
| Real TLS user-mode boots | Pending; required campaign contains 6 boots and 204 syscalls |
| TLS binding refusal controls | All 243 controls rejected their mutations; the original 103-object inputs were reread unchanged |
| New TLS syscall-stack refusal controls | All 41 new controls rejected their mutations; the original 93 controls remain required in the full 134-control campaign |

The component stack analysis measures 9,704 bytes for authorization, 16,344
for the frame entry and 712 for the independent active-GS leaf. These are
component measurements. The complete static callback proof includes call returns
and the original 224-byte callback debt: the TLS bounds are 944, 9,936 and
16,576 bytes. Its total runtime maximum remains 55,984 bytes; the required
172,048 bytes fit the unchanged 262,144-byte syscall reservation.

## Compiler and source custody

Both published compiler source closures and their original validators are
retained. Fresh TLS-call qualification reproduced the original lock after
restoring the original Debian binutils 2.44 binaries. The working desktop
combination independently validates the original kernel-TLS producer with its
actual Ubuntu 2.42 tools and the released TLS-call producer with its actual
2.44 tools. The 15 compiler inputs pass their original validators under the
normal PATH without an outer LD_LIBRARY_PATH. No source lock or earlier report
was rewritten to label a changed environment as the original one.

The current runtime build freezes 555 source inputs and checks all 66 changed
source files against their exact Git blob and SHA256 values. Its source
manifest is [candidate-source-manifest.json](candidate-source-manifest.json).
The external driver records the filesystem connector's exact empty
helper-publication lock as a non-source artifact, while retaining the first
driver's refusal and continuing to reject any other unexpected source change.

## Complete CI and preserved failures

The main workflow retains all original 96 Make targets, adds the three TLS
campaigns, and verifies the resulting 99-target receipt with 1,282 assertions.
The focused callback workflow retains its seven campaigns and 30 original
guest boots while using the current 103-object build and 15 compiler inputs.

The exact 97-object GitHub run 49996015255 failed when its old activation test
encountered the new boot-observe report schema. Its original job log is
[github97-original-job.log](github97-original-job.log). The new tests explicitly
select and hash-check the retained activation report for 96-, 97- and
103-object inputs; the original 151 refusal controls remain. The exact
97-object desktop build reached BUILT. Its independent verification then
failed with ENOSPC while creating a temporary stack-analysis directory. The
original failure is retained; verification of the same immutable report is
being repeated with task-private scratch space on /data. The 103-object
build also uses an isolated /data TMPDIR. Its earlier job was confirmed
cancelled before the new run was started; no product source or compiler gate
changed.

All failed authoring, linker, source-context and launch attempts remain
identified in the delivery record and original receipts. The unobserved
launch was fenced using its exact request digest; its historical outcome
remains unknown and its original request was not replayed.

GET_FS/GET_GS copyout, scheduling, migration, SMP and asynchronous interruption
coverage remain open work. The current TLS integration is scoped to the
bound single-BSP, single-initial-task runtime.

## Evidence

- [Native graph source index](native-graph-source-index.json)
- [Fresh current-source component](fresh-current-source-component.json)
- [Current-source context and original-context comparison](fresh-current-source-context.json)
- [Complete static link preflight](static-link-preflight-report.json)
- [Original raw ABI rejection controls](raw-abi-18-rejection-controls.json)
- [Complete 243 binding and 41 new stack refusal controls](static-binding-and-stack-controls.json)
- [Complete 103-object static executable binding](static-executable-binding.json)
- [Released producer evidence index](released-tls-evidence-index.json)
- [Original tool receipts](original-tool-receipts.json)
- [Owner, SET compatibility and independent oracle evidence](../tls-user-snapshot-20261216/component-index.json)
