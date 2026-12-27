# Block-local ext2 parsing and ownership scans

Use a new compiler output directory with the same pinned disjoint
producer and Hepta sources as the [block12 rebuild](disk-init-block12.md).

```sh
python3 -I -S -B tools/rebuild_disk_init_block12.py --block14 \
    --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output "$BLOCK14"
python3 -I -S -B tools/rebuild_disk_init_block12.py --block14 --verify \
    --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output "$BLOCK14"
python3 -I -S -B tests/test_disk_init_block14.py \
    --build "$COMPACT14_WITH_SPANS" --block14-compiler "$BLOCK14/compiler-rebuilt-2"
```

Keep `--compact14-compiler` and `--ownership-spans` in the guest
build and add `--block14-compiler "$BLOCK14/compiler-rebuilt-2"`.
The option selects both the ext2 parser in slot 27 and the ownership
verifier in slot 60. The rebuild of each reference object is still
required. The block allocator has fourteen private edge arguments
and a separate result slot. It reserves 240 bytes of scratch.

The host checks compare the entire parser call through the native
fetch provider, including malformed views and all output buffers.
An independent owner-set model checks the other provider across
publication, duplicate and lifetime cases. The decoder checks
20,193 native instructions and 984 internal branches. The parser
loses two page probes. The owner keeps its instruction boundaries
and reduces the private owner and scan frames to 400 and 384 bytes.

Run the regular PC and Q35 boots, the distinct-register fault suite,
their replays and the negative controls. The CPU replay checks three
ordered ownership scans on every user launch with adjusted caller
and child addresses. The prelink graph and linked images must select
the paired objects. The original profile retains its prior addresses.

With [block-local PMM](disk-init-block-pmm.md), the tested
120-provider image used 16,976 bytes at the boot peak, down from
17,632. The parser entry bound fell from 13,672 to 4,632 and the
anonymous ownership entry bound from 8,712 to 3,512. The required
boot reservation is 55,024 bytes. The unchanged configured capacity
is 65,536 bytes. These measurements apply only to this configuration.
