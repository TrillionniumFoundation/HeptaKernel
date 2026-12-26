# Compact memory startup frames

Use `--compact-memory-compiler "$COMPACT"` with `--resource-compiler`
in the boot builder. The Python keyword is `compact_memory_compiler`.
The compact compiler comes from `tools/rebuild_disk_init_compact.py`.
Omitting the option keeps the archived memory coordinator.

```sh
python3 -I -S -B tests/test_disk_init_boot_resources.py \
  --resource-compiler "$BOOTCALL" --core-compiler "$CORE" --resource-phase \
  --compact-memory-compiler "$COMPACT"
```

The compact compiler must reproduce archived object 079 in disjoint
mode and produce identical compact object bytes twice. Only the source
profile token changes. The complete frame comparison checks every
function, private call and exported result slot. The ordinary native
admission graph covers the compact coordinator and seven unchanged
providers. Both loaded kernels bind the full relocated text. The PMM
and first user memory claim retain their archived object digests.

The host differential test passed 367 cases, including all 192
single-bit input extent changes. The resource stack bound fell from
20,176 to 19,632 bytes. The overall boot peak of the
[combined image profile](disk-init-image-prepare.md) is still 20,384
bytes under the unchanged margin policy.

The CPU checks now include the PMM and first claim arguments and return
sites, plus the full ENOMEM result on a low-memory claim. The strict
trace count rejected an initial PC missing-init run with a duplicated
QEMU translation block. A full fresh PC and Q35 campaign passed all
20 boots, 642 replayed calls and 2,012 negative checks. The previous
606-call profile also passed replay and controls with this option
omitted. Full Linux acceptance remains on hold.
