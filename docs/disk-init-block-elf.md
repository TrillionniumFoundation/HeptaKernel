# ELF preparation with block-local frames

Use the [block14 configuration](disk-init-block14.md) and add
`--block-elf`. This switches the prepare, metadata and fixed layout
providers in native slots 78, 28 and 49. The metadata check has
a thirteen-argument control-flow edge and uses the same fourteen-value
private layout as the parser. The public ABI stays unchanged.

```sh
python3 -I -S -B tests/test_disk_init_block_elf.py \
    --compact14-compiler "$COMPACT14/compiler-rebuilt-2" \
    --block14-compiler "$BLOCK14/compiler-rebuilt-2"
```

The host checks all three rebuilt originals, compact references
and block-local objects. A separate decoder compares 4,956 machine
instructions and 243 branch targets. Independent metadata and
layout models exercise 118 inputs with guards on the full image,
runtime and startup buffers.

Prelink admission binds all three replacements in the seven-object
import graph. Both linked images must preserve the selected text
and relocation targets. The regular guest campaign verifies the
loader's 32-byte metadata and 64-byte scratch buffers. Bad magic
returns 2 without a layout call. The dynamic executable reaches
the layout check, where status 8 maps to ENOEXEC. Successful calls
pass a 40-byte stack request. Replay checks these boundaries,
including private calls and results. Run the resource refusals,
distinct-register fault cases and negative controls too.

In the 120-provider configuration with [block-local memory
admission](disk-init-block-memory.md), ELF preparation used 3,752
bytes at peak, down from 13,272. The image preparation bound fell
from 15,784 to 15,112 and the whole boot peak remained 16,816.
The new option is disabled by default.
