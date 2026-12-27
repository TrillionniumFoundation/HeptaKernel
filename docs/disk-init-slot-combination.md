# Slot allocation for the specialized HIA disk reader

`--slot-tlb-compiler` accepts the current snapshot implementation after
`--snapshot-start`, including the optional `--snapshot-direct` and
`--snapshot-copy` stages. Copy requires direct. Each specialization still
runs in order and retains its source, ET_REL pair and proof. Only the
terminal snapshot object enters the guest.

Rebuild the slot compiler as described in [disk-init-slot-snapshot.md](disk-init-slot-snapshot.md).
For the full standalone exercise, select an image with all three stages.

```sh
for prior in snapshot-start snapshot-direct snapshot-copy
do
  python3 -ISB tests/test_disk_init_slot_snapshot.py \
    --build "$IMAGE" --slot-tlb-compiler "$SLOT_TLB" --prior "$prior"
done
```

The slot compiler first reproduces the unmodified kernel-tlb object.
The slot variant must then match its own source, object and proof hashes.
Disassembly must retain every control-flow edge, function offset and
instruction count. The proof also checks the producers of stack operands,
including along branches. All recorded predecessor stages are checked
before the selected bytes and observation sites are bound to the guest.

| Stage | Smaller frames | Instructions retained | Largest frame before | Largest frame after |
| --- | ---: | ---: | ---: | ---: |
| Split startup | 15 of 34 | 5530 | 2688 | 1328 |
| Direct | 18 of 37 | 5368 | 2448 | 1328 |
| Copy | 19 of 38 | 5349 | 2288 | 1328 |

In both specialized implementations the disk reader uses 944 bytes,
the startup dispatcher 672 bytes and the initializer 656 bytes. Guest
tests check the stack at each observed call and return, the disk progress
words and, for copy, the captured snapshot bytes. Neither specialization
changes the disk request count or the ABI. Full Linux acceptance remains
on hold.
