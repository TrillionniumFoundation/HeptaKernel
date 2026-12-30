# Original-C scalar qualification through Make

The root Makefile and `tools/linux_scalar_native_v2.mk` expose complete scalar
qualification and saved-observation replay through the same recipes.

| Component | Complete qualification | Saved replay |
| --- | --- | --- |
| [Reciprocal scale](native-linux-reciprocal-scale-v2.md) | `qualify-linux-reciprocal-scale-v2` | `replay-linux-reciprocal-scale-v2` |

## Complete qualification

Supply the already qualified Core compiler and disjoint compiler directory,
then select a fresh component output. The parent output may already exist;
the component directory must be absent so an earlier attempt remains intact.

```sh
LC_ALL=C LANG=C make qualify-linux-reciprocal-scale-v2 \
  HIA_SCALAR_CORE_COMPILER=/absolute/qualified/core \
  HIA_SCALAR_DISJOINT_DIR=/absolute/qualified/disjoint \
  HIA_SCALAR_NATIVE_WORK=/absolute/fresh/scalar-campaigns
```

The target checks the source author, complete case catalog and original-C
provenance, then runs the original build, native campaign and audited saved
replay in sequence. `qualify-linux-scalar-v2` selects every component in the
table. `HIA_SCALAR_NATIVE_PYTHON` defaults to `/usr/bin/python3`; every Python
entry uses `-I -S -B`. Add `-f tools/linux_scalar_native_v2.mk` to select the
same target directly from the fragment.

The reciprocal-scale campaign preserves the original 527-byte HIA source and
all 8,097 existing labeled raw-u64 argument pairs, including repeated stimuli.
It compares actual unsigned-int32 C parameters and returns with the full HIA
u64 result. Eight compiled incorrect variants make 8,105 calls per side in
total. The deliberately incorrect shift31 result retains all 8,589,934,588
units of its u64 value; the original C result remains separately typed.

## Saved observations

Point replay at the original native report and a fresh replay directory:

```sh
LC_ALL=C LANG=C make replay-linux-reciprocal-scale-v2 \
  HIA_SCALAR_REPLAY_REPORT=/absolute/original/native/report.json \
  HIA_SCALAR_REPLAY_WORK=/absolute/fresh/scalar-replay
```

The original reports bind absolute paths, full argument arrays, compiler and
library identities, and the unchanged source closure. Preserve those paths
when restoring retained evidence. Replay loads no subject library, compiles
no subject and invokes no HIA or original-C target. It permits and records
eighteen original static decoder subprocesses across nine modules. The
complete native campaign and independent archive review are retained in the
[component evidence](../validation/native-linux-reciprocal-scale-v2-20261230/README.md).
The [Make entry evidence](../validation/native-linux-reciprocal-scale-entry-v2-20261230/README.md)
retains all four root/fragment command routes and an actual root-Make saved replay.

These scalar entries qualify the named component. The production default,
guest integration and whole-Linux acceptance retain their separate gates.
