# Owner v2 integration: independent source and stack review

Source integration commit: `d6d72fa0c857623bedbcbc5efa469746f1ac3b28`.
Its tree is `b457c0244cb1087fe56078751eb24795ac7263f3`, exactly the local
`89c4b0a82ada01af1f4f18d2f173f56d5fb45902` tree reviewed here. The merge adds
69 paths from owner-v2 parent `ea9afd60`; no existing path changes.

## Actual independent work

- Read and hashed all 495 locally selected evidence files against both retained
  manifests. The complete remote inventory has 524 files; 29 remain remote.
- Compared 218 native-source and 225 host-source entries to canonical Git blobs
  of their respective original commits (443 comparisons).
- Re-ran the original `measure_stack` analyzer on the retained 233,632-byte
  linked retirement library. All 14 export bounds match the original native
  report. The maximum required bound is 63,808 bytes under the unchanged
  65,536-byte policy. This is the standalone library check; it does not prove
  its future physical residency or a combined boot-image stack.
- Verified the exact reversible two-helper source split and the 30 unchanged
  owner functions. The original owner-host inverse derivation also passes.
- Executed the original mapping, owner-v2 and retirement source-binding
  routines on the merged tree, plus the original mapping host input checks;
  all 219 loaded source paths match that Git tree.

## Attribution and remaining work

The original 44 subject compilations and eight gates belong to source
`67a32464ec69cfbd04eec6e824f761d532beaa8a`. The original 2,381 owner host
calls belong to `a045d1a659530258b98d0b2c1492f76419e46d9a`. This review adds
zero subject compilations, zero native entries and zero guest boots. It does
not reassign those old runs to the combined source commit. The omitted host
roots journal was not independently replayed locally in this review.
The separate full 18,849-case retirement behavior campaign and combined
runtime qualifications require their own terminal records.

`root-review.json.gz` and `combined-source-preflight.json.gz` are deterministic,
lossless gzip copies of the original reports. `publication.json` binds the
uncompressed sizes and SHA-256 values. `stack-report.json` is the complete
original analyzer output from the independent remeasurement. Run
`python verify_review.py` here to verify retained file bytes, decompression,
source-count attribution and the recorded 14-export comparison. That reader
performs no compiler, native-subject or guest execution.

Full Linux acceptance remains `HOLD`; a complete HIA rewrite is not claimed.
