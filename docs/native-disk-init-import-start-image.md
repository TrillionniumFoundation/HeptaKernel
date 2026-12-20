# Import-start 101-object image candidate

The explicit `tools/build_disk_init_import_start_runtime.py` builds the coordinator image from 101 complete native objects and 33 boot assembly calls. The ordinary import coordinator owns the original prepare-then-import sequence; its two existing provider objects remain in their original 100-object prefix positions.

The candidate keeps the original default runtime and its proof functions as a byte-pinned dependency. It retains every previous image assertion except the explicitly changed schema, 100-to-101 inventory, replaced import handoff, and the new physical comparison. The four original stack provers and their capacities are unchanged.

A comparison image is linked from the same native build's original 100 objects and original assembly. Both old ELF encodings and both new ELF encodings are retained. All original data and BSS roots, including the four stacks, must keep their final absolute addresses. Readonly addresses are bound at their actual linked locations. The new writable 107-byte request authority is checked separately from the original resident-root inventory; the 619-byte coordinator authority is an aggregate of the original 512 bytes and this copy.

`--native-report` permits reuse only after the original full native verifier accepts the unchanged report and all of its original inputs. The original report and an exact local copy are retained and reread. This mode records zero new native compilations or gate calls. It is incompatible with compiler flags. A normal fresh build requires all thirteen original-plus-compact compiler arguments. `--verify-only` rejects every build argument.

This source is a candidate. Native-image construction, the original host campaigns, complete physical and transport checks, all four whole-runtime stack proofs, and the guest qualification must pass before production qualification. `runtime_qualified` remains false and full Linux acceptance remains HOLD.
