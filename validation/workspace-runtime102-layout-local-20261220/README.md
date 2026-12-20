# Qualified workspace layout chain through selected runtime102

Source `b694a3a78d8425bd832fa2e4f2ba057d341acccf` passed the complete new
four-object layout campaign and its independent saved replay in a clean
isolated checkout on 2026-12-20. Both commands exited 0. The saved replay took
16.426 seconds and produced empty stderr. The source qualification was followed
by this evidence-only publication.

The first command assembled four complete ELF64 relocatable objects: the
legacy workspace fixture, default runtime100, import-start runtime101 and
selected timer-activation runtime102. The replay added zero assembler
invocations. Both executions added zero HIA compiler, native-subject or guest
entries. The campaign froze and rechecked 219 source inputs.

| Boundary | Actual observation |
| --- | --- |
| Historical binder | All 13 original projection/object-check helpers retained verbatim; complete runtime97 v1 and runtime99 v2 result shapes and values reproduced |
| Default runtime100 | Distinct v3 result; original full mapping ABI unchanged; six original source and five original object controls retained |
| Import-start runtime101 | All 133 original storage symbols retained; only the canonical 107-byte request copy at `.data[624:731]` admitted; 33 bytes changed from zero; all 39 original object controls rejected |
| Selected runtime102 | All 145 runtime101 storage symbols and complete storage contents retained; three additional altered-storage objects rejected |
| Saved replay | All four original objects, source pins, complete historical bindings and all three transitions independently reread |

The complete data payload is deliberately reported as unequal across the full
chain because runtime101 installs the request copy. The original checker
verified all bytes outside the 107-byte range, the complete canonical readonly
request, all 17 data relocations and 275 readonly relocations. The selected
runtime102 object retains that complete runtime101 storage image. All four
original stack boundaries remain unchanged.

`complete-layout-evidence.tar.gz` retains the original complete qualification,
saved verification, all four objects and their command/stdout/stderr records,
both historical source replays and the fixed historical binder. `manifest.json`
records every member's byte count and SHA-256 and the original saved-replay
command receipt. Every member was read back and matched after archiving.
Original absolute paths remain in the reports; relocating evidence does not
claim another invocation of the original checker.

```sh
python3 -I -S -B tools/check_workspace_runtime102_layout.py \
  --output build/workspace-runtime102-layout-r1
python3 -I -S -B tools/check_workspace_runtime102_layout.py \
  --output build/workspace-runtime102-layout-r1 --verify-saved
```

Reproduction needs a clean checkout of the exact qualified source, both fixed
historical commits named in the checker and a fresh first-run output directory.

This result establishes relative object layout and its versioned source
compatibility. It does not qualify the newly combined owner-v2 native graph,
live task-memory ownership, final linked placement, resident fit, complete
runtime stacks or actual guest behavior. Those remain independently qualified
execution boundaries. `runtime_qualified` remains false and full Linux
acceptance remains `HOLD`.
