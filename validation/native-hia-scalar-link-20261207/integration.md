# Independent scalar-link release review

The original 12-file evidence package remains unchanged. Its 1078 original
payloads, four compiler generations, two actual main Make invocations, final
qualification, legacy comparison and development failures retain their original
hashes. Root reran the supplied artifact reader with `--live` and compared every
payload to the corresponding live original; this operation executes no compiler
or subject.

The separate `independent-review.py` uses no campaign oracle. It compiles three
ordinary user-space HIA modules with the final locked compiler. One provider
has two scalar exports; the middle object calls both and repeats one import,
including an actual u8 return; the top object depends on the middle and the
shared provider. The six possible input-object orders all pass the existing
native prelink gate with three objects, eight interface records, five actual
relocations and the correct dependency order.

After admission, GNU ld links the unchanged original objects. Independent ELF
readback permits only the declared rel32 operands to change. All loaded text
must match the final ELF. Five actual high-bit and wraparound calls to the top
HIA entry produce the manually computed full-u64 results. The host never calls
the provider on behalf of the compiled caller. Compiler, gate and input objects
are reread at the end. These six gate calls and five scalar vectors are separate
from the original final suite, and add zero Linux or guest qualification.

`root-review-originals.tar.xz` and `root-review-manifest.json` retain all 35 new
review sources, objects, complete bundles/gate output/workspace, linker output,
shared object, script and result. They supplement the original archive and its
artifact index; neither original is silently replaced.

`root-readback.py` checks both sets of originals, complete identical compiler
images and the one-line bootstrap-header adaptation, all sixteen final gate
observations, fourteen compiler refusals and eighteen equal legacy comparisons.
It also validates the original artifact index and exact coverage of the 22
frozen source/integration inputs by the CI trigger lists. The published result
uses live checking; portable archived-byte checking is available without it:

```sh
python3 validation/native-hia-scalar-link-20261207/root-readback.py \
  --output /tmp/scalar-link-root-readback.json
```

The review script imports only the previously published standard-library ELF
reader and records its hash. No host-mode review runs QEMU or privileged code.
The public ABI remains scalar-only; ordinary three-view entries and borrowed
view composition are explicitly outside this release.
