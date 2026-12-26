# HIA boot return and block storage

Use `--bootpair-compiler` in place of `--bootvector-compiler` with
`--stopvector-compiler`. The previous boot and frame vector options
remain available. This extension uses the existing sixteen boot
argument words and the four static stop words.

```sh
python3 -I -S -B tools/rebuild_disk_init_compilers.py \
  --root "$HEPTA_INPUT" --kernel-compiler "$KERNEL_COMPILER" \
  --output "$OUTPUT" --with-bootpair --with-framepair --with-stopvector
python3 -I -S -B tests/test_disk_init_bootflow.py \
  --bootpair-compiler "$OUTPUT/bootpair/compiler-rebuilt-2" \
  --early-compiler "$EARLY" --image-compiler "$IMAGE" --entry-compiler "$ENTRY"
```

## Boot and stop boundary

Contract 28 in `.hia.3abi` returns a full-width status in RAX and a
tag in RDX. The HIA outcome block assigns the unexpected-return tag
only when the user-entry handoff returns zero. Every nonzero status
keeps its original bits. The callback refusal clears RDX and the
IST1 trap path supplies its frame address there. The handoff to the
shared stop path consists of CLI and one direct jump. The former
test, conditional branch and return-tag immediate are absent.
Both boot and fault paths reach the original stop owner.

## Stack and compiler checks

Only the public HIA entry reuses its sixteen 16-byte local slots
between blocks. The compiler rejects a second definition in the
same block assigned to an occupied slot. Variable reads already
require the current block. Outgoing argument copies are complete
before assigning any destination. Private helpers retain independent
frames. Tests include the exact slot limit and one definition beyond it.

The entry frame shrank from 928 to 416 bytes. The maximum boot stack
fell from 18,912 to 18,400 bytes, or 59,296 with reserves. The two
syscall checks remain at 57,456 bytes and the fault bound at 4,000.
The combined compiler rebuild and receipt covered 35 native stages.
Host checks passed 36,878 cases and the previous two profiles passed
36,872 and 36,869.

PC and Q35 passed 20 fresh boots and replay with 1,344 native calls,
two traps and two capture returns. The CPU checks both result words
on refusals. The zero return is exercised by the guarded host probe.
An earlier Q35 exit trace contained a repeated translation block
and was rejected. The complete campaign passed on rerun with the
same image and settings. Controls rejected 11,918 invalid cases.
The previous direct-frame image passed replay and 11,907 controls.
Full Linux acceptance remains on hold.
