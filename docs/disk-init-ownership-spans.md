# Bounded HIA scans of page ownership metadata

Add `--ownership-spans` to a disk-init build with `--compact14-compiler`.
The flag selects a replacement for object 060 only. The previous object
remains an input to the comparison. Omit the flag to use the previous
ownership checker unchanged.

```sh
python3 -I -S -B tests/test_disk_init_ownership_spans.py \
  --compact14-compiler "$COMPACT14"
```

## Checks

The new HIA functions check the size, magic, version and arena count,
the first and last offsets, each increasing pair of offsets, physical
page alignment and limits, reserved fields, per-arena bitmap length,
unused bits, free counts and disjoint physical spans. Only a fully
validated arena participates in later pairwise comparisons. The earlier
checks for frame ownership, allocation lifetime, claim and book remain
unchanged. The export and ordinary HIA interface stay byte-compatible.

The previous scan used one 9,136-byte private frame. Seven functions
now use 608 to 1,088 bytes each. The build decodes the direct calls and
checks both normal and compact layouts against the same composed source.
The full reachable stack proof includes nested calls and returns.

## Results

Across 2,530 host calls the independent model agreed on 453 successes,
620 invalid arguments and 1,457 ownership failures. The checks compared
73,858,051 bytes of read-only input and 485,760 bytes of canaries.
The 120-object bootflow image passed 20 PC and Q35 boots, 940 traced
boundaries on replay, and 7,836 refusal checks. The trace verifies the
three consecutive scans of pool, claim and staged metadata at startup.

| Stack path | Prior bytes | Current bytes |
| --- | ---: | ---: |
| Anonymous ownership, from its entry | 13832 | 8712 |
| Full boot | 20432 | 20080 |
| Full boot including reserves | 65392 | 64336 |

The physical memory manager now sets the boot peak. The fault, syscall
and callback bounds remain 4,016, 57,536 and 57,536 bytes. The startup
campaign covers the supplied memory map and does not establish full Linux
compatibility.
