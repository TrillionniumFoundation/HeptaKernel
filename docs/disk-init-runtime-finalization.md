# Late runtime build finalization

The runtime101 builder compiles and links its inputs, computes all four stack
proofs, verifies the complete saved build, generates an artifact manifest, and
verifies it again. A temporary-directory quota failure during the first full
readback can occur after the native objects and both ELF images have already
been written. Such a build remains `FAIL`; it is not a qualified runtime.

`tools/finalize_disk_init_runtime.py` repeats both complete verification passes
for this specific late failure without recompiling or changing the kernel. It
does not replace the original failed report. Its separate output records that
failure's exact bytes, SHA-256, path, and error, together with the finalizer's
own source identity. A successful new report has status `BUILT`, while
`runtime_qualified` remains false and full Linux acceptance remains `HOLD`.

## Preconditions

- The caller supplies the complete SHA-256 of the original saved report.
- The original report has schema `heptakernel.disk-init-runtime-build.v1`,
  status `FAIL`, and the exact recorded `OSError(122, 'Disk quota exceeded')`.
- All 101 native objects, linked images, source and tool identities, native
  bindings, frozen-image time, and four stack-proof fields are already present.
- Final full readback and the root artifact manifest have not completed.
- The original report, output directory, and new report destination have no
  symlink components. The new report is a separate, absent file in the original
  output directory, not `report.json` or `artifact-manifest.json`.

Missing or changed artifacts are rejected by the unchanged production
`verify_runtime` implementation. An arbitrary build error, incomplete build,
failed proof, existing output, or existing root manifest is not a supported
recovery input. The finalizer does not rewrite source identities or relax a
proof, compiler qualification, object binding, or executable-byte check.

## Invocation

First select a private writable temporary directory on a filesystem with
sufficient free bytes and inodes. Set `TMPDIR` for every build, readback, and
qualification process using it. Do not clear other jobs' temporary files.

```bash
TMPDIR=/absolute/private/temp-directory python3 -I -S -B \
  tools/finalize_disk_init_runtime.py \
  --runtime-report /absolute/runtime-output/report.json \
  --expected-sha256 THE_OBSERVED_COMPLETE_SHA256 \
  --output-report /absolute/runtime-output/finalized-report.json
```

Only after both full verification passes succeed is the new report published
with an atomic create-only operation. The original failure and all native
objects remain unchanged. Subsequent consumers must explicitly use the new
`finalized-report.json`; existing `report.json` references continue to identify
the failed attempt.

An exception during finalization is not success. Inspect the retained job and
files rather than blindly replaying it. A publication or durability error can
leave an output present, and a failed second pass can leave a root manifest.
The finalizer refuses to overwrite either. It is not a transaction against
uncooperative concurrent writers, and the owned build directory must remain
quiescent during verification.

## Scope of evidence

The finalization operation rebuilds zero objects and performs zero guest
executions. Offline tests of its publication and error handling use synthetic
receipts and mocked heavy verification; they do not qualify native code.
Actual native behavior, both-image static binding controls, QEMU boots, IRQs,
system calls, and the complete Linux compatibility matrix require their own
separate results against the successfully finalized report.
