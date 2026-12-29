# Offline complete-original reference catalog bundle

The frozen original reference provenance auditor requires 44 complete, specifically pinned upstream files. This standard exact-blob materializer manifest is a direct path/blob/SHA/size projection of the verified provenance catalog (not a new source claim). It uses canonical upstream paths for the complete original file bytes and the same pinned Linux commit.

Use already obtained exact files arranged at canonical paths:

```sh
python3 tools/materialize_native_linux_sched_supplied_optin_bundle_v1.py \
  --manifest compatibility/native-linux-sched-reference-original-bundle-v1.json \
  --from-bundle <existing-exact-source-bundle> --out <fresh-original-bundle>
python3 tools/audit_native_linux_sched_reference_provenance_v1.py \
  --original-bundle <fresh-original-bundle> --check
```

Or supply an explicitly authorized local object store that already contains the exact Git blobs using `--git-store gregkh/linux=<local-linux-object-store>`. This utility does not fetch or download Linux.

Actual work materialized 44 exact source paths and 1,514,574 source bytes from the previously verified local source proof bundle into a fresh destination, checked the catalog projection, then re-ran the machine auditor with identical 118-fixture provenance ledger. Seven whole, 61 contiguous, 49 composite/cropped and one profile-specialized derived reference, zero unresolved bytes. No new upstream fetch or native replay; whole original source files are inputs to static reference provenance, not replacements or deployment.
