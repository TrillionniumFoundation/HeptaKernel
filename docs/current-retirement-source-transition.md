# Current retirement source boundary

`tools/check_current_retirement_integration.py` binds the original retirement
qualification inputs to the default runtime100 and selected runtime102 source
tree. It does not reuse a historical runtime execution result for current code.
The original runtime99 inventories, source guard, and layout checker remain
byte-identical and retain their original meaning.

## Preserved and changed inputs

The original main manifest at
`compatibility/retirement-owner-v2-main-integration-20261220.json` contains 250
qualified source inputs and 175 imported blobs. Their union has 398 distinct
paths. The current guard checks every original identity against the fixed
`57c37b9d38edb8dc0ff7a35ecb11ddc1320dc055` Git tree. It verifies all 175 imported
blobs and 248 unchanged source inputs directly from the current checkout.

Only two of those 250 qualified source paths have declared successors:

| Path | Historical boundary | Current boundary |
| --- | --- | --- |
| `arch/x86_64/disk_init_boot.S` | Runtime97 boot | Runtime100 default boot |
| `tests/default_task_workspace_mapping_boot_binding.py` | Original v1 binding | Versioned v1, v2, and v3 binding |

The exact old and current byte lengths, SHA-256 identities, and Git blob IDs are
recorded in `compatibility/current-retirement-source-transition.json`. The guard
recovers both original source blobs from the fixed historical commit into its
output directory, checks their complete identities, and records the recoveries.
It does not replace either current source with an old file. No additional
qualified input change is accepted implicitly.

The runtime102 branch had also changed the mapping ABI digest and propagated it
into seven dependency files. The versioned binder retains the original ABI, so
those dependencies must retain the original pins too. This successor restores
the mapping builder, model, cases, host runner, mapping compile workflow, mapping
behavior workflow, and derived task-memory workflow byte-for-byte from the
original main tree. The guard checks all seven restorations. Historical mapping
model or native evidence is not relabeled as a new execution.

## Source and layout gates

Run in a clean tracked checkout with the fixed original commits available:

```sh
python3 -I -S -B tools/check_current_retirement_integration.py \
  --output build/current-retirement-source
python3 -I -S -B tools/check_current_retirement_integration.py \
  --output build/current-retirement-source --verify-saved
python3 -I -S -B tools/check_workspace_runtime102_layout.py \
  --output build/workspace-runtime102-layout
python3 -I -S -B tools/check_workspace_runtime102_layout.py \
  --output build/workspace-runtime102-layout --verify-saved
```

The current source guard checks the full retirement input set and preserves
original identities. The separate layout gate assembles four objects, replays
the historical bindings, and composes the default100 to import101 to selected102
storage proof. Its canonical 107-byte request-copy exception remains explicit.
Neither gate proves that the owner-v2 native graph or the complete kernel has
executed on the new source tree.

`workspace-runtime102-layout.yml` runs both gates on `main` and current
integration branches. The original `runtime99-boot-layout.yml` now selects a gate from the
exact boot/binder blob pair. The historical99 pair still executes the original
runtime99 source and layout commands. The declared100/v3 pair executes the new
source guard and selected102 layout commands. Any other pair fails before a
route is selected. The original branch filter is retained.

`current-retirement-owner-v2.yml` also runs on `main` and current integration
branches. It checks the current source boundary and selected storage before
invoking the source-derived `tools/run_current_retirement_owner_v2_ci.py`. The
[current orchestration](current-retirement-owner-v2-ci.md) preserves the complete
original runner through eleven reversible edits and records explicit phase
budgets after a measured preparation timeout. It retains both
fixed upstream compiler commits, all five producer rebuilds, 44 subject object
compiles, eight native graph gates, 18,849 host calls, and the independent saved
replay. Those are required execution counts, not results implied by adding the
workflow. The original owner-v2 workflow and runner remain among the 175
byte-identical imports. This separate workflow leaves their historical source
and behavior contracts intact.

Each source run writes the complete 250 current input identities, 175 preserved
import identities, five preserved historical resources, seven restored
dependency identities, two recovered original sources, and the selected layout
input identities. Saved verification rereads both current sources and original
Git blobs and requires an exact match to the saved report.

The result remains `runtime_qualified: false` and full Linux acceptance remains
`HOLD`. Fresh owner-v2 graph compilation and host execution, full runtime
compilation, and guest execution are separate required gates for the combined
source tree.
