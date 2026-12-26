# Offline ordinary opt-in exact-blob bundle materializer

The earlier clean remote replay manifests pin individual exact blobs. This utility materializes a fresh bundle without checkout, network requests or writing to any source repository. It accepts exact already-fetched source bundles (including several component bundles for the union), or explicitly supplied local Git object stores keyed by repository. It obtains only the pinned blobs through read-only git cat-file; it does not fetch or assume a branch name is sufficient. All bytes must match pinned size, SHA256 and Git blob SHA. Duplicate contributions must be identical. The resulting destination is fresh, verified and atomically renamed from a private staging directory; the utility refuses an existing destination.

Example with exact component bundles:

```sh
python3 tools/materialize_native_linux_sched_supplied_optin_bundle_v1.py \
  --manifest compatibility/native-linux-sched-supplied-union-optin-v1.json \
  --from-bundle <horizon-bundle> --from-bundle <category-bundle> \
  --from-bundle <statistical-bundle> --out <fresh-union-output>
```

Or provide each authorized object store that already contains the manifest's exact objects, e.g. `--git-store TrillionniumFoundation/HeptaKernel=<local-store> --git-store gregkh/linux=<other-local-store>`. Re-run the corresponding ordinary opt-in runner on the output. This is offline preparation, not an automated remote authentication or git fetch mechanism.

Actual verification: materialized all 46 union paths from three independently remote-derived source bundles, then ran the full ordinary union replay and matched its exact previous receipt SHA 745a5be613a02e43d7837a2c9a32fd29be96b5b6071af9b09a08c95aa9868fcb. Independently wrote the six exact scalar-generator source blobs into two disposable local Git object stores, materialized a clean bundle via git cat-file and a separate copy-mode bundle, then replayed the generator and native scalar closure; exact receipt SHA 8347d58f973f02e3e71f78b732db75f91d675415c69e2907382891fd201dca2b. Eight controls rejected missing input, changed duplicate, extra file, symlink, path traversal, duplicate manifest path, missing Git blob and existing destination while retaining its content. No original kernel/runtime/production action and no default CI wiring. Controls describe this tested ordinary offline materializer, not a general filesystem security guarantee.
