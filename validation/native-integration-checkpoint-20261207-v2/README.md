# Published native integration and remaining full obligations

The exact published source tree at
`86f252db44295ee4a8ebad3aee87e0f89fafed3b` contains **277 HIA sources and
40 non-HIA target source files** under `src` and `arch`. The mechanical closure
checker returns **HOLD**, with all 17 complete gates and all 422 complete
x86 syscall-table obligations still pending.

The check materializes every published target source, every ledger-referenced
implementation/evidence file and the unchanged closure scripts directly from
Git objects. The 379-file, 6940499-byte snapshot is identified by original Git
OID, byte count and SHA-256 in `snapshot-files.json`. The updated progress
ledger is its only override. Parallel unpublished native page-fault, exec and
dupfd work is excluded. The temporary materialization is reproducible from the
recorded commit and is removed after the retained reports are written.

This ledger update records five qualified increments from four published
commits:

| Commit | Bounded increment |
| --- | --- |
| `44de3d6` | Native saved-register lseek/F_GETFD coordination |
| `e1d2da8` | Actual PIT-driven timeout recovery and real DMA completion |
| `9c17c9f` | One-call native dup/close ownership and four actual Linux loss-recovery pairs |
| `86f252d` | Native F_SETFD with separately qualified raw-capture and actual exec effects |

No gate or syscall status changes. The source-family obligations and the two
full-completion flags also remain unchanged. The fcntl row now explicitly
distinguishes the older four-descriptor sidecar duplication fixtures from the
canonical 8992-byte OFD owner. The inventory limitation now reflects the already
reconstructed full tracked tree while retaining evaluated Kconfig, complete
architecture ABI, generated UAPI and resolved driver-ID obligations.

`closure-report.json` lists the pending gates, family counts and all remaining
non-HIA target files. `negative-controls.json` confirms that the unchanged
checker rejects twelve malformed manifests and holds a false completion claim.
`receipt.json` binds the exact commands, source tree, updated ledger and reports.
The regression directly executes the same Python script used by
`make test-closure`; it does not rebuild or rerun the native campaigns.

These are mechanical prerequisites and evidence references. They add zero
native/VM executions and do not establish full Linux behavior or semantic
safety. Remote workflows were queued at the last check; no remote CI success
is claimed.
