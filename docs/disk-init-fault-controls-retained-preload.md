# Retained native8 source census ordering

The second retained8 attempt completed all eight original saved readers, then
failed the outer source-census comparison. Its final report remains a preserved
failure; none of its artifacts or earlier attempts is rewritten.

A separate fresh-process, import-only diagnosis reproduced the exact difference:
631 source inputs before loading the eight original observers, 632 afterward.
The sole addition was the original `tests/test_disk_init_user_paging.py`
(26,497 bytes; SHA-256
`d86c518fa5f6ebf942a1aeaa6e11ef925b9076fcc62c461ec90f5f7d8cb81eac`).
No existing source changed or disappeared. This diagnosis ran no saved semantic
reader, native subject, compiler or guest.
The exact transferred diagnostic is retained in
[`source-inventory-difference.json`](../validation/runtime102-retained8-preload-20261226/source-inventory-difference.json).

`tests/test_saved_disk_init_fault_controls_native.py` now authenticates the
original campaign index and loads all eight original observers before its first
source census. Each import goes through the unchanged `original_module` reader,
using the current, index-bound original report and its published observer source
receipt. The producer records those report/module identities in
`observer_preload`; the saved verifier repeats this same order in a fresh
interpreter and checks the recorded identities before comparing source inputs.

The original complete source census, input snapshots, final source comparison,
component-object bindings and semantic readers remain required. No source is
filtered out, no incremental change is ignored, and no original main or
`verify_saved` implementation is replaced.

Run the targeted controls with:

```sh
python3 -I -S -B tests/test_disk_init_fault_controls_retained_preload.py
```

The six controls use actual original module bodies and minimal source-receipt
fixtures. Fresh-process probes confirm that both entry points load all observers
before the first census and that repeated imports leave the ambient census
unchanged. Negative controls reject missing, repeated or reordered reports,
changed report receipts, failed original reports and wrong observer sources.
They stop before semantic replay and carry no native or full-campaign credit.
The local census fixture isolates the ambient-module branch because archived
Linux dependencies are not part of the local unit fixture; the separate remote
diagnosis supplies the complete 631-to-632 source comparison.
