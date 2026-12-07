# Integrated main status

`receipt.json` identifies the exact immutable staged tree inspected through
an isolated `git archive` snapshot. The unchanged `make full-acceptance`
command returned 2/HOLD. `closure-report.json` is its original stdout:
260 HIA sources, 37 non-HIA target source files, 17 pending complete gates
and 422 pending complete syscall-table obligations.

The coverage ledger now includes already-published bounded file exec and
native VFS/exec return, the corrected pinned open-name ordering, native
IPv6 UDP and actual native PIC/PIT IRQ0. It retains every source-family
identity and syscall-table row and does not mark a full gate verified.
The execve x86-64 row now records IN_PROGRESS for its published bounded
implementation; the x32 row is unchanged.

`ci-observation.json` preserves the actual GitHub Actions status for
`deaab22ba7ff0010cac559ce89bafe401ecae563`. Queued jobs have no passing
conclusion and are not used as execution evidence.

The closure receipt files themselves are added after the inspected tree
exists, so that tree excludes its own receipt. Component reports remain
bound to their own copied source/object/image identities; their counts
are not disjoint whole-system coverage.
