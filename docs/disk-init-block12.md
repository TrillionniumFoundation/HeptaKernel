# Block-local HIA frames for import and memory claim

Use the compact12 build as the reference. Supply the same pinned
Hepta source tree and disjoint native producer to the rebuild tool.
Use a new output directory for the first invocation.

```sh
python3 -I -S -B tools/rebuild_disk_init_block12.py \
    --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output "$BLOCK"
python3 -I -S -B tools/rebuild_disk_init_block12.py \
    --root "$HEPTA" --disjoint-compiler "$DISJOINT" --output "$BLOCK" --verify
python3 -I -S -B tests/test_disk_init_block12.py --build "$COMPACT12_BUILD" \
    --block12-compiler "$BLOCK/compiler-rebuilt-2"
```

The native bridge increases compiler instruction capacity. Its
successor implements the block-local allocator. All five executable
stages and their three source inputs have pinned hashes. Verification
requires both successor rebuilds to match the original successor.

Add `--block12-compiler "$BLOCK/compiler-rebuilt-2"` alongside
`--compact12-compiler` in the guest build. Both import and memory
claim must change together. The previous objects are rebuilt and
checked before their replacements are admitted in slots 25 and 56.

Each basic block gets its own sequence of physical stack slots, with
the same offsets reused in subsequent blocks. Logical variable IDs,
type checking and borrow tracking remain function-wide. A block can
only see its own variables. The compiler stages all edge arguments in
a separate 208-byte scratch area before filling the next block's
parameter slots. This keeps loop edges and reordered arguments safe.

The checker derives a slot map from the reference source and compares
every native instruction, including the wrapper. It permits only
the predicted slot displacements, page probes and branch offsets.
Symbols and relocations must move by the exact probe reduction.
Both profiles retain the public ABI. Host tests also compare status
and full guarded output buffers for eleven disk inputs.

In the [boot view](disk-init-bootview.md) configuration with 120
providers, the peak boot stack falls from 17,888 to 17,632 bytes.
The required reservation is 56,992 bytes. The syscall, callback
and fault bounds are unchanged. Run the full guest suite, its replay,
the distinct-register fault suite and both negative control suites.
For both boards this profile fixes the QEMU instruction clock at
shift 3. At shift 4 the PC timer interrupted the page return before
its translation block ran and produced an extra trace row. The
checker still rejects repeated rows and revalidates the exact
command on replay.

The default build, its instruction clock and the full Linux
acceptance decision are unchanged.
