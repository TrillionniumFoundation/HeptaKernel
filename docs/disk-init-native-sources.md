# Rebuilding unchanged disk-init providers from HIA

The kernel-link builder compiles unchanged providers before choosing the
final object list. Each program and compiler has a recorded SHA-256. The
builder compiles each original program twice. For single-entry exports it
runs the HIA ELF export writer and compares the original and renamed code.
The resulting object must match its slot in the runtime102 manifest. For
each rebuilt slot, the builder writes the fresh bytes directly to the
native object directory and skips extracting that object from the archive.

## Entry compilers

Use the pinned Hepta checkout for these three profiles at
`565ee9bb13c06e6aaf748611747617379b76c4c2`. The base compiler directory
contains the existing qualified kernel toolchain. From the HeptaKernel root
use absolute paths for the inputs and a new directory for the output.

```sh
mkdir "$ENTRIES"
for profile in syscall-capture user-frame irq-user
do
  script=$(printf '%s' "$profile" | tr - _)
  "$PYTHON" -ISB "tools/bootstrap_hia_${script}.py" \
    --root "$HEPTA" --base-compiler-dir "$BASE" --output "$ENTRIES/$profile"
done
```

Add `--native-entry-compilers "$ENTRIES"` alongside `--kernel-link` to
either disk-init builder. Omitting this option preserves the archived
entry inputs. The kernel, disjoint and existing startup compilers rebuild
the other unchanged providers without extra flags.

## Functional comparison

The test accepts a kernel-link image from before or after source rebuilding.
It recompiles the providers and compares every object against that image.
When the original build used the same profiles, it also compares the full
source receipt.

```sh
PATH="" "$PYTHON" -ISB tests/test_disk_init_native_sources.py \
  --image "$BUILD/image" --kernel-compiler "$KERNEL" \
  --disjoint-compiler "$DISJOINT" --anon-compiler "$ANON" \
  --resource-compiler "$BOOT" --timer-compiler "$TIMER" \
  --native-entry-compilers "$ENTRIES"
```

On the 125-provider snapshot-copy configuration, five compiler profiles
rebuilt 35 objects. Adding the three entry profiles reproduced all 38
unchanged providers, including 20 renamed exports. These objects totaled
292,880 bytes. The reconstructed guest ELF64, ELF32 and compatibility
library were identical to the previous kernel-link outputs. The receipt
records whether each compiled object occupies its matching slot in the
final executable.

The archive still supplies the historical report, linker script and
predecessors for providers selected by later replacements. These results
cover this disk-init configuration. Full Linux acceptance remains on hold.
