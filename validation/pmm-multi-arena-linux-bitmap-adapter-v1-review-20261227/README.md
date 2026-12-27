# Independent PMM adapter review

The fixed r4 adapter source is
`5f7b3501c1e2c5f77abdcd0d7cf38c44d4e6518cdf42bcafa7b32f3f69969893`.
`functional-review.json` records an independent native run of all 156 existing
multi-arena directed inputs against the original interval/set model. These
review calls are separate from the implementation's qualification campaign.

No actionable functional defect was found in that source revision. Checks
compare complete request, IO and state allocations, including both guards,
the old 24-byte reply and the preserved IO gap. All eight COUNT/error-COUNT
cases preserve the request scratch. The 21 fully admitted ALLOC/FREE cases
produce the exact translated request, including valid FREE requests whose
address belongs to no arena. Late-invalid arenas and late overlaps retain the
complete state according to the original model's error priority.

The linked library contains the complete unchanged 23,217-byte v2 leaf text
exactly once, and disassembly shows the adapter's single direct call to
`pmm_contiguous`. Loaded text is checked before and after the calls. The
adapter's three borrowed ranges end before subsequent control flow.

Source review also checked the three caller candidates: old reply bytes seed
the private scratch before invoking; the original three loans end before
publishing those reply bytes back. An early inner refusal therefore preserves
the old reply. Exact parent inverses are rechecked by the review script.

Reproduce from the checkout, using the retained r4 probe and unchanged v2 leaf
object, with assertions enabled:

```sh
python3 -I -S -B validation/pmm-multi-arena-linux-bitmap-adapter-v1-review-20261227/review_adapter_r4.py \
  --probe /home/agent/heptakernel-72bd-pmm-adapter-probe-r4 \
  --leaf-object /home/agent/heptakernel-72bd-pmm-build-r4/native-build/objects/subject.o
```

The native functional/source review does not qualify guest boots,
default-runtime adoption or the complete boot stack. Those gates remain
separate evidence obligations.

## Independent saved-evidence reader review

`reader-review.json` records a separate replay of the accepted native R3
evidence. The reader reconstructs all 2,658 catalog calls, 7,974 complete root
observations and 5,316 entry/return journal records. Its build obligations
require exactly 56 source inputs, 84 artifacts and seven command records; the
execution directory separately requires six artifacts and its worker command.
The verifier reconstructs the complete 48,497 linked text bytes, including the
original v2 leaf, the direct call relocation and inter-object padding. Native
prelink output and sealed descriptor link inputs bind the same two objects.

No actionable reader defect was found in this revision. Source inspection
confirmed that missing/trailing records, incomplete maps, changed catalog
metadata and lifecycle discontinuities cannot be replaced by a matching
manifest digest. The worker actually carries each lifecycle's returned state
into its next native call, and the saved reader independently checks that
continuity. Source and artifact key sets are reconstructed from fixed
obligations rather than the supplied manifest.

The independent run passed all 16 fixed refusal controls, including a removed
file together with its manifest entry, a forged command argument, a changed
prelink answer and a changed byte in the linked leaf. It disabled native
subject/library loading, compiler invocation and admission gate execution.
Only six exact read-only `objdump` calls were permitted, each decoding the
retained linked text. No forbidden execution was attempted. All protected
source and evidence files remained unchanged.

Reproduce without executing the native subject again, using a fresh output
directory:

```sh
python3 -I -S -B validation/pmm-multi-arena-linux-bitmap-adapter-v1-review-20261227/review_reader.py \
  --report /home/agent/heptakernel-72bd-pmm-adapter-native-r3/report.json \
  --output /home/agent/heptakernel-72bd-pmm-adapter-review/reader-r3-repeat
```

The review script copies the build only for refusal fixtures. The accepted
native run and its retained reports are read-only inputs. This reader review
does not add native calls to the implementation's qualification count.
