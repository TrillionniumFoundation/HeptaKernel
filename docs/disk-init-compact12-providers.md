# Compact ext2 import and first user memory claim

The optional `--compact12-compiler` argument switches two existing providers.
It requires `--compact-memory-compiler`, `--compact-fetch` and
`--import-block-size`. With no compact12 compiler the previous pair is unchanged.
The [compact12 compiler](disk-init-compact12.md) builds both providers
from the original HIA sources with just the program profile changed.

```sh
python3 -I -S -B tools/rebuild_disk_init_compact.py \
  --root "$HEPTA" --disjoint-compiler "$DISJOINT" --compact12 --output build/compact12
wide=build/compact12/compiler-rebuilt-2
python3 -I -S -B tests/test_disk_init_import_exec.py \
  --core-compiler "$CORE" --exec-compiler "$DISJOINT" --import-compiler "$COMPACT" \
  --import-request --import-block-size --compact-fetch --compact12-compiler "$wide"
python3 -I -S -B tests/test_disk_init_boot_resources.py \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" --resource-phase \
  --compact-memory-compiler "$COMPACT" --compact12-compiler "$wide"
```

The builder first requires byte-identical legacy recompilation, then checks
the new object identities and compares decoded ordinary metadata, call graphs
and frame sizes. The only replacements are object 025 (specialized ext2
import) and object 056 (physical claim). The latter retains exactly one
relocation to the pinned page provider. The checker reconstructs the loaded
bytes and follows each export to its private body. CPU traces also bind
the private argument area, result slot, frame pointers and returned status.

Each private frame shrinks by 368 bytes and each export by 48. On the
119-object [early startup profile](disk-init-early-start.md), the early
bound drops from 20,320 to 18,848 bytes and the image bound from 20,384
to 19,536. The user handoff determines the overall peak of 20,256 bytes,
so the reserve rule requires 64,864 of the existing 65,536 bytes.

The host suites passed 921 import and exec cases and 367 resource cases.
PC and Q35 passed 20 fresh boots, 708 replayed calls and 2,337 negative
controls. The previous 676-call campaign also passed replay and controls.
Full Linux acceptance remains on hold.
