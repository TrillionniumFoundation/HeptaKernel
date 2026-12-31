# Owned exec source and five-object static CI

[Run 52935993183](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52935993183) completed successfully at `d4afbf9225c4c2f9cb23eec065ff97c74901083b`, job `163890180740`. The previous source-freeze failure remains preserved under `docs/evidence/exec-path-source-static-ci-52935066661/`.

## Results

The source author reproduced the 55,770-byte HIA owner exactly. All nine source/dataflow groups and 35 behavioral cases passed. These evaluate the actual wrapper and word writer with explicit models at the capture and prepare call boundaries.

Both independent stack analyses read all 265 original sources and 323 static artifacts. The 245,293-byte linked text contains 37,700 decoded instructions: 37,696 reachable instructions and four padding instructions, with 103 functions, 696 direct call sites and 147 synchronous trap sites. The entry requires 30,600 bytes plus the eight-byte external return address. The existing `3 * bound + 4096` rule requires 95,920 bytes: the 65,536-byte diagnostic is short by 30,384 bytes; the separate 131,072-byte diagnostic passes.

These measurements cover the original five-object graph. The eighteen-object preparation graph, its actual kernel caller and asynchronous context require their own qualification. Neither diagnostic changes the existing 262,144-byte syscall/IRQ stacks or 16,384-byte fault stack. The CI performed zero new HIA compilations, generated subject calls, physical-copy executions or guest boots.

## Complete evidence

The downloaded artifact ZIP has 692 members, 23,583,923 uncompressed bytes and SHA-256 `f6c2a7cd683d36017c91ac492044739f244174595538dc85c062fe1e2f483eae`. `readback.py` was executed against all 5,462,513 ZIP bytes. It checks all 14 current sources against Git object identities, every original archive member and mode, complete stack inputs, streams, scope and arithmetic. Its actual result is `readback.json`.

The 938,716-byte `original-ci-evidence.tar.xz` retains all 83 current CI members, including the unchanged original 609-member static archive and its index. Its SHA-256 is `20001db6a8ff40261db81225a97c2e442e5f995b3f623d8984d33e8cf6916af8`. Every retained member was read back with complete bytes and modes after packing. The nested archive preserves the remaining original files without a second expanded copy. The index, raw decoder streams, source results, run record and step summaries are included.

```sh
python3 -I -S -B readback.py original.zip /absolute/fresh/readback-output
```

No runtime adoption or full Linux rewrite completion is inferred from this static result.
