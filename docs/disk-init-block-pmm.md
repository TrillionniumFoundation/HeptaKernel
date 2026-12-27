# Block-local physical memory management

Use the [block-local import and claim](disk-init-block12.md)
configuration, retain `--compact-pmm` and add `--block-pmm`.
The same block12 compiler builds the coordinator, discovery and page
providers. All three replacements are required. They occupy native
slots 53, 54 and 55 in the existing graph.

The host checks exercise each provider against independent models.

```sh
python3 -I -S -B tests/test_disk_init_compact_pmm.py \
    --compact12-compiler "$COMPACT/compiler-rebuilt-2" \
    --block12-compiler "$BLOCK/compiler-rebuilt-2"
```

Omit the block compiler to compare the compact12 reference. Both
variants use the native linker. The candidate also checks every
instruction, movement of stack references and branch target.
The coordinator model covers publication, duplicate requests and
page lifetimes. The page models include disjoint regions, holes,
read-only inputs, zero lengths and placement at both guard pages.

The prelink gate binds all eight resource providers. Both ELF images
are checked against the selected objects and relocated caller bytes.
The CPU replay recomputes stack addresses at each public and private
call. The PC and Q35 maps have different firmware record lengths,
which remain part of the discovery checks. The normal claim path
checks eight page operations. Low-memory cases retain their prior
refusal points.

In the 120-provider guest, the maximum stack below the PMM entry
fell from 12,136 to 5,816 bytes and the memory startup path fell from
13,192 to 6,872. The whole boot maximum stayed at 17,632 bytes,
limited by image preparation. These findings apply to the tested
profile only. The option is disabled by default.
