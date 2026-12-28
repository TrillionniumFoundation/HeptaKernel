# Accepted bitmap memory guest campaign, 2026-12-27

See [the integration document](../../docs/native-disk-init-bitmap-memory-guest-v2.md)
for the native graph, scope, physical oracle, stack bound, and reproduction.

- `summary.json`: measured results, image identities, and stack bounds.
- `raw-evidence.tar.gz`: 705 original accepted r2 campaign files.
- `manifest.json`: original paths, sizes, modes, hashes, and archive identity.
- `verify_capsule.py`: portable read-only inventory and byte verification.

The accepted campaign executed 26 guests, captured 52 calls, verified 72
physical pages, and detected all eight fault controls. Independent semantic
replay rejected 17 evidence mutations with zero new compiles, calls, or boots.
Default-runtime installation remains false; full Linux acceptance remains HOLD.

Archive prefixes are `build/`, `execution/`, `qualified-tools/`, and `replay/`.
Original paths are preserved in the manifest. Host GNU tools and QEMU are
identified by hashes and receipts; their binaries are not duplicated.
Full saved semantic replay binds original paths and tool identities.
Fresh reproduction on another host uses the repository make target.

```sh
python3 -I -S -B validation/native-disk-init-bitmap-memory-guest-v2-20261227/verify_capsule.py
```
