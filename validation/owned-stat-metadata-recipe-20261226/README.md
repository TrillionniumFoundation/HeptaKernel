# Owned-stat metadata reference recipe repair

The independent reference builder `tests/vfs_path_stat_support.py` finishes
with `status = COMPILED`. The runtime consumer wrapper accepts only `PASS`
and `BUILT`. Routing this reference build through that wrapper therefore
rejects its successful terminal state before the metadata consumer can run.
In the public Makefile this affects `normalized-open`, whose consumer macro
invokes that wrapper. The default `frozen-open` macro already invokes Python
directly; it is not claimed to have failed at this status gate.

`tools/disk_init_runtime.mk` now invokes only the independent reference
builder with `$(PYTHON) -B`. Its compiler arguments and output directory are
unchanged. The actual metadata consumer still runs through
`$(disk_init_runtime_consumer)`, with the same provider and reference report
arguments. The wrapper's accepted status set is unchanged.

`source-check.json` records the exact original source statements, whole-file
identities and before/after recipe identities. The repaired Makefile hash is
`b922773079afb22f262713de39a6661e4483668c319378d43fba5d929da17cfd`.
The original builder and wrapper bytes agree with the frozen execution
sources. This source-level check starts no compiler, native owner or guest;
it is separate from the ongoing metadata original-main campaign.

The original frozen execution trees and their historical reports are
preserved. This repair alone does not change runtime qualification or full
Linux acceptance.
