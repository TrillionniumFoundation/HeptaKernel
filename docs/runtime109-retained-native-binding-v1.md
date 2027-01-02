# Runtime109 retained native binding across source roots

The runtime109 composition failure in [run 53251114664](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53251114664)
occurred after the complete original runtime105 24-case guest campaign and its
independent replay passed. The initializer, route and frame component stages
also completed. Linking the two runtime109 ELF images reached the retained
101-object binding and then failed before a complete runtime109 build report.
The run therefore supplies no runtime109 guest qualification.

## Cause and correction

`disk_init_umask_runtime109_objects_v1.composition_binding` called the current
checkout's `disk_init_callback_dispatch_runtime_build_support.linked_binding`
with a native report from the original checkout. The unchanged recursive
verifier eventually reached this admission in
`disk_init_memory_build_support.verify_build`:

```python
assert {str(path) for path in resource_layout.source_paths()} <= set(built['source_inputs'])
```

The source bytes were retained, but the imported `resource_layout.ROOT` came
from the candidate checkout. Its new absolute paths are not the original
report's source keys. This is a verifier namespace mismatch; it is not grounds
to remove the source-path assertion or rewrite the original report.

The new `tools/disk_init_original_native_binding_v1.py` starts an isolated
Python process in the original source root recorded by runtime105. It checks
all original source receipts, requires the retained native source closure to
be included, and requires the current and original native verifier files to
have identical complete bytes. The interpreter must also match the original
runtime105 identity. That child then calls the complete original
`linked_binding`, including its recursive `verify_build`, on the unchanged
native report and the actual newly linked ELF64/ELF32 images.

All source and image identities are rechecked after the call. The supplied
native report must remain unchanged. The result must retain all 101 original
objects in both images. The runtime109 composition still binds the additional
eight objects, complete metadata, relocations, native ownership, image ranges,
bootcall aggregates and all four stack proofs through its existing functions.
No original verifier, report, HIA source or stack limit is changed.

The build binding retains a deterministic reader receipt with original and
current verifier identities, complete source and report digests, interpreter
identity, image identities, canonical process input/output digests and exit
status. The canonical child output is the complete retained binding already
included in the result. Successful recomputation produces the same receipt.

## Regression validation

Run:

```sh
/usr/bin/python3.13 -I -S -B tests/test_original_native_binding_v1.py -v
/usr/bin/python3.13 -I -S -B tests/test_disk_init_umask_runtime109_pipeline_v1.py
```

The eleven reader tests reproduce the exact absolute-path admission failure
using two byte-identical, explicitly synthetic source trees. They then verify
cross-root and same-root binding, deterministic readback, and refusals for
foreign roots, missing native source receipts, changed sources or verifier,
different interpreter identity, original recursive rejection, image damage,
report mutation and image mutation during verification. These tests exercise
the import and integrity boundary; they create no HIA or kernel execution.

Both existing runtime109 workflows run this regression before their expensive
qualification stages and retain its complete output, exit code and resource
record. The existing pipeline tests also check the workflow command structure.

The subsequent hosted run 53261834093 now passes the complete runtime109
build and independent build readback. Its guest preflight exposes a separate
[original-root provider call](runtime109-retained-provider-v1.md), whose new
boundary passes 27 regressions and the production source-only check. All 45
guest boots and saved semantic replay remain the actual qualification gate. The original105
workflow additionally retains its separate fresh 24-boot original baseline.
Default runtime adoption and whole-Linux acceptance remain separate from this
composition repair.
