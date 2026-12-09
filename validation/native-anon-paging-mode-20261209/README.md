# Live paging-mode admission evidence

`summary.json` indexes three executed campaigns:

| Campaign | Executed checks | Result |
| --- | --- | --- |
| `mode-campaign-r2` | 28 PC/Q35 guests: seven CPU configurations × historical/repaired HIA × two boards | PASS, including six reproduced historical wrong-mode publications |
| `pf-mode-regression-r1` | 30 pre-existing PFE02 normal/refusal guests with the regenerated callback | PASS |
| `pf-mode-early-refusal-r1` | Two actual CPL3 page faults with CR0.WP clear | PASS; no callback state, log, selected-frame, pool or leaf-table changes |

The two original reserved-PTE/QEMU discrepancies remain in the PFE02 report
as architectural failures with zero qualification credit. The historical
compiler controls were not rerun. The earlier successful focused mode report
is retained as `mode-campaign-r1.json.gz`; its repeated executions are not
additional qualification credit. The final r2 harness additionally records
its direct source dependencies and launcher identity.

Each `.json.gz` expands to the original report bytes whose hash appears in
`summary.json`. `execution-artifacts.tar.xz` retains  the final focused-mode
campaign and both PFE02 runs, including compiler-emitted objects, linked guest
images, source snapshots, raw table/frame streams, stderr and reports.
`artifact-sha256.json` binds every archived file. The archive is small because
the complete captured page tables and physical pools contain substantial
repeated/zero data; those bytes were not omitted from the observations.

The full target remains HOLD. The repaired contract, exact source history,
unsupported-mode risks and reproduction commands are documented in
[`native-anon-paging-mode.md`](../../docs/native-anon-paging-mode.md).
