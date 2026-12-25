# Device preparation through the shared HIA string provider

Retained qualification: [component checkpoint](../validation/native-disk-init-device-prepare-string-v1-20261225/component/summary.json).
The `test-disk-init-device-string-native` and `verify-disk-init-device-string-native`
Make targets expose the actual native and saved campaigns. The existing native
primitive workflow includes this composition as a third independent matrix job.

`src/disk_init_device_prepare_string_v1.hepta` implements the existing device
preparation responsibility using `native_linux_memset_v1` from the complete,
unchanged `src/linux_string_v1.hepta` object. The real production responsibility
is the 256-byte ordinary-RAM device context cleared before the first disk
snapshot. The original device preparation source, runtime101 assembly, runtime
builder, compiler locks and stack policies remain unchanged.

## Exact caller behavior

The new export is `native_disk_init_device_prepare_string_v1`. Its two `mutbuf`
parameters have exactly 512 and 256 bytes; the machine ABI is four words:
runtime address, runtime extent, device address, device extent. The return value
is a complete u64. Incorrect extents return u64(-22) before reading or writing
either root. Both roots must be accessible, stable, exclusively owned and
disjoint ordinary RAM; this is not MMIO or a concurrent publication operation.

For admitted roots, the coordinator calls
`native_linux_memset_v1(device, offset=0, value=0, count=256)` exactly once. Its
full-u64 result is checked before any runtime publication. A nonzero result is
returned unchanged, including values whose low 32 bits are zero. On zero, the
coordinator performs the original sequential publications:

| Runtime byte offset | Publication |
| --- | --- |
| 144 | `device_admitted = 1` |
| 16 | `phase = 3` |
| 48 | Snapshot count incremented modulo 2^64 |

The other 488 runtime bytes are preserved. On a provider refusal the complete
runtime is preserved. The coordinator does not claim to undo arbitrary device
writes by a faulty provider. The real provider admits the already checked
256-byte clear and returns zero; refusing providers are explicit native test
controls, never production provider substitutes.

The source derivation preserves the original admission, publication sequence,
word encoding and wrap semantics. It renames the coordinator and its internal
helpers, replaces only the dedicated byte-clear loop, and adds the provider
import and full-width result branch. The build verifier independently recreates
that derivation from the source pinned by the original device preparation ABI.

## Two actual native objects

`tests/disk_init_device_prepare_string_v1_build_support.py` compiles both exact
complete sources twice with the pinned disjoint compiler and an empty PATH.
The object order is always `[coordinator, complete_string_provider]`. The
caller has one export and one import; the provider retains all seven exports.
The closed ordinary graph has two objects, nine ABI records and one external
rel32 call. It uses the unchanged original native prelink24 gate.

The gate and GNU ld consume the same sealed memfd snapshots. The verifier
checks the exact caller signature and relocation, all provider exports, whole
object text, every relocation result, complete linked ABI bytes, dynamic loader
metadata and complete loaded text. Linker alignment bytes are accepted only
when they decode into explicitly enumerated architectural NOP encodings.
Every exported function's transitive stack bound is reconstructed from the
linked ELF on saved verification under the existing `3 * (body + 8) + 4096`
rule and 65,536-byte component capacity.

The build API is:

```python
build(output, *, core_compiler, disjoint_compiler_dir)
verify(report)
```

The report exposes `caller`, `provider`, ordered `object_paths` and
`object_sha256`, `graph`, `library`, complete `native_text_binding`, `stack`,
and `source_inputs`. The default verifier rejects deliberately modified
control graphs. Native tests opt into their separate control reports.

The complete accepted R2 campaign on 2026-12-25 recorded 4,048 production
calls: 3,792 successes and 256 shape refusals. These comprise 3,368 cases from
the existing independent model, 168 additional full-width extent cases and
512 calls through retained live-root histories. All 8,096 complete allocations
were compared. The separate protected process passed 21 PROT_NONE refusals
and eight guard-boundary successes. Five separately compiled control calls
also passed their respective expected acceptance or detection conditions.

The coordinator has 3,015 bytes of machine text. The unchanged complete
provider has 8,718 bytes; nine alignment NOP bytes make the linked text 11,742
bytes. The two complete metadata blocks occupy 2,944 bytes. The coordinator's
transitive body bound is 2,456 bytes and its required capacity is 11,488 bytes.
Independent saved CLI readback rechecked the 4,048 observations and all five
control graphs without new subject execution. The provider object SHA-256 is
`ffbb5d04ca34a5ffa021d0fd86e44c78bdf47d95208e5f07a194fb1c23d0dfde`,
identical to the separately qualified string R2 object.

R1 retained its successful production and protected observations but failed
while binding a control graph's prefixed alignment NOP. That unsuccessful
aggregate remains retained. R2 used explicit canonical NOP byte validation;
the production coordinator and provider sources were unchanged.

## Qualification and saved readback

`tests/test_disk_init_device_prepare_string_v1.py` reuses the existing
device-preparation test's independent byte-array model. It executes boundary,
single-device-byte, counter-carry and malformed-shape cases at eight host
alignments, adds full-width extent aliases, and retains the same live roots
through 64-call histories. Each ordinary observation stores actual complete
before/after allocations, including both guards for both roots.

A separate process tests admitted roots ending at inaccessible pages and
malformed full-width extents backed by PROT_NONE. Explicit separately compiled
controls cover a 255-byte clear, a skipped provider call, complete high-word
and negative provider refusals, and a truncated provider-status guard. The
refusal controls require unchanged runtime bytes and exact full-width status;
the three incorrect coordinators must disagree with the independent model.
Every control graph must also be refused by the production build verifier.

Saved verification regenerates the deterministic corpus, rechecks every
complete allocation and result, validates operation counts, binds the
protected process output, reconstructs every graph's stack and checks the
recorded control outcome. It performs no new subject compilation, subject call
or subject library load; the recorded objdump decoder is used for static
stack reconstruction.

```sh
python3 -I -S -B tests/test_disk_init_device_prepare_string_v1.py \
  --core-compiler /absolute/qualified/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/qualified/disjoint \
  --output /absolute/new-device-clear-output

python3 -I -S -B tests/test_disk_init_device_prepare_string_v1.py \
  --verify-only /absolute/new-device-clear-output/report.json
```

To compile the production component alone for a real runtime image:

```sh
python3 -I -S -B tests/disk_init_device_prepare_string_v1_build_support.py \
  --core-compiler /absolute/qualified/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/qualified/disjoint \
  --output /absolute/new-device-clear-build
```

## Default-image boundary

The existing production entry borrows the runtime resident root and ordinary
RAM `[0x5f0000, 0x5f0100)` inside the existing device-context reservation. Actual
image adoption must preserve memory admission, page publication, CR3 reload,
PIC masking, one BSP with IF clear, the four live stack exclusions, and the
success-only handoff to the unchanged snapshot provider. This component does
not create that physical authority or change the default runtime selector.

A runtime candidate must retain and bind the original 101 objects, append the
two qualified whole objects, bind its actual assembly call, preserve historical
metadata sections, re-prove all four complete-image stack domains and execute
fresh guest qualification. Component host results do not supply those guest
results. Default-runtime integration and full Linux acceptance retain their
separate gates.
