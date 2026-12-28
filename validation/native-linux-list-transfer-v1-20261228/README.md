# Native HIA list transfer — 2026-12-28

The selected native campaigns qualify `list_cut_before` and `list_bulk_move_tail` under the existing stable, exclusively owned arena contract. The implementation and Make/CI entries are described in [the delivery overview](../../docs/native-linux-list-transfer-v1.md).

The two primary campaigns contain 7,048 ordinary native calls, 87 separately counted protected-memory calls and 12 detected compiled incorrect implementations. A separately authored contract runner contributes 11,531 additional calls, 23,636 forward/backward ring decodes and 5,201 retained-buffer continuity checks. Complete saved replay covers all 18,579 selected ordinary observations without new subject calls, compilations or library loads.

`selected-native-evidence.tar.xz` contains every regular file from the selected primary and joint runs, their saved-observation controls, the bound source inputs, qualified disjoint compiler files, core executable and decoder. `manifest.json` records each original path, mode, size and SHA-256; every archive member was read back and compared before publication. Reports preserve original absolute paths. The archive is an original raw record; reproducing execution on a new host uses the locked tool restoration and Make targets.

`receipt.json` records exact selected counts. Earlier joint-contract development run r1 and incorrect-implementation calls are excluded from the selected-subject total. The selected joint run is r2, bound to the final reader. All seven negative saved-replay controls reject their altered records. Generic saved-stack controls pass for both primary objects.

There are zero guest executions in this delivery. Default runtime adoption, concurrent publication and Linux raw-pointer ABI compatibility retain separate obligations. Whole-Linux acceptance remains **HOLD**. The CI workflow has nine matrix jobs and ten locally syntax-checked shell blocks; hosted success requires its own Actions result.
