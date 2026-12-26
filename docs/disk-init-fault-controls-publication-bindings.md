# Runtime102 publication bindings

This explicit adapter applies the three original publication binding control
catalogs to the actual fault-controls runtime102 ELF64 and ELF32 images. It
preserves the old runtime101 verifier and calls that verifier only through the
candidate's original baseline verification. The original consumer mains are
not executed by this adapter.

| Original target | Static refusals | Scope |
| --- | ---: | --- |
| `test-disk-init-callback-observe-binding` | 44 | Full-width callback arguments, transport, native text and ABI metadata, predecessor receipts, resident roots, all four stack exclusions and writable permissions |
| `test-disk-init-exit-publish-binding` | 53 | Process/runtime views, complete dispatch status, terminal selection and halt, native text and metadata, predecessor and symbol bindings |
| `test-disk-init-fault-publish-binding` | 37 | Complete architectural frame/control record transport, diagnostic forwarding, stack restoration, native text and metadata, predecessor and symbol bindings |

The 134 entries keep the original catalogs and order. Each ELF mutation flips
one specified bit in one specified section byte; the complete file is compared
with its unmodified candidate parent. Both containers receive the complete
applicable catalog. Mutated images are retained and never executed.

The candidate selector first verifies the complete 102-object image, the
original 101-object baseline, all native text/metadata and the current stack
proofs. The selected publication objects are compared in full with the actual
candidate graph, including distinct byte-identical coordinator object copies.
The original layer readers, graph binders, transport and physical-view checkers
then run without replacing their functions. Each negative group is bracketed
by positive verification of its unmodified candidate.

Runtime102 changes control-register capture ownership: it uses the HIA
fault-controls provider, while architectural frame capture still resides in
assembly. The adapter records those two facts separately and requires the
candidate's complete transport proof to agree. It does not reuse the old
assembly-capture claim for the new image.

Run from a complete checkout with the retained runtime102 and original
baseline artifact trees available:

```sh
python3 -I -S -B tests/test_host_disk_init_fault_controls_publication.py \
  --runtime-report /absolute/runtime102/report.json \
  --output /absolute/new/publication3
python3 -I -S -B tests/test_host_disk_init_fault_controls_publication.py \
  --verify-report /absolute/new/publication3/report.json
python3 -I -S -B tests/test_disk_init_fault_controls_publication.py
```

Saved verification rederives every single-byte mutation, reads its complete
retained ELF, repeats the original semantic rejection and compares the exact
ordered result catalog. It also checks all source snapshots, the complete
artifact census, interpreter identity and the original positive bindings.
It creates no replacement files and adds no guest, native, compiler or original
consumer-main executions. A missing file or infrastructure exception does not
count as a valid negative test. Failed attempts retain their output directory
and a `FAIL` report; callers must select a new output for a new attempt.

These are static candidate binding checks. They do not replace the ordinary
native publication campaigns, the actual guest matrices, or whole-runtime
acceptance. The default profile remains unchanged and full Linux acceptance
remains `HOLD`. Actual campaign results must be published separately; the
adapter and its local controls alone are not an executed runtime102 result.

The nine local control tests pass without skips. They independently read the
transport-offset catalogs from the original test ASTs, check both complete
image mutation boundaries, reject missing or linked artifacts and substituted
source-as-snapshot receipts, and ensure that an admitted mutation or an
infrastructure failure cannot become a recorded semantic refusal.
