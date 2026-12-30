# Native weighted bitmap OR and XOR

This additive component provides `native_linux_bitmap_weighted_or64_v1` and `native_linux_bitmap_weighted_xor64_v1`. Each export writes the complete original OR/XOR bitmap words, then returns the population count of the requested logical bits. The source retains complete byte-exact copies of the existing HIA OR and XOR providers. Their parent module remains unchanged.

This document defines the qualification procedure. Model checks and generated source do not establish native execution. Completed build, native, protected and audited-replay receipts belong in a separate validation directory; source-bound documentation remains fixed during qualification. Default runtime adoption, guest execution and full Linux replacement remain outside this component. Full Linux acceptance is **HOLD**.

## ABI, admission and last-word data

Both exports have the signature:

```text
(pair: readbuf, raw_nbits: u64, raw_right_offset: u64,
 destination: mutbuf) -> u64
```

The native ABI has six words: pair address, pair extent, raw bit count, full-width right offset, destination address and destination extent. The pair is one real readonly owner. Its left input starts at the view, and its right input starts at the specified offset in that same view. The slices may overlap or be identical. The mutable destination must be a separate disjoint owner.

Admission retains the copied providers' order: destination cap of 4,096 bytes, pair cap of 8,192 bytes, low-32-bit count normalization, zero-count success, logical bit limit of 32,768, complete destination and left extents, full-width right-offset bounds, and complete right extent. All refusals precede the first store and return the unsigned-64 encoding of `-22`. Each slice and destination need `ceil(nbits / 64) * 8` bytes. Zero count ignores the full-width right offset only after both capture caps pass.

Successful nonzero calls write every byte of the complete last word. Padding bits above the logical count retain the OR/XOR of the original input bits. Only the returned weight excludes padding. Destination bytes beyond the complete-word extent remain unchanged.

| Example | Written value | Returned weight |
| --- | --- | --- |
| OR of two all-one words, one logical bit | The complete all-one word | 1 |
| XOR of identical input slices, 65 bits | Two complete zero words | 0 |
| OR of all-one 4,096-byte inputs, 32,768 bits | All 4,096 output bytes are ones | 32,768 |
| Zero count and out-of-capture right offset | No bytes changed after cap admission | 0 |

The new counter reads the destination within the normalized logical count. Its bit index is at most 32,767, byte offset at most 4,095 and sum at most 32,768. Identical native memory-access order to Linux is not claimed.

## Original C and real readonly aliases

`tests/linux_bitmap_weighted_binary_v1_reference.py` exposes `build`, file-only `verify`, `source_paths` and `c_signatures`. Its dedicated lock binds the original Linux bitmap and software-weight definitions at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.

The ABI-only exports are `oracle_bitmap_weighted_or` and `oracle_bitmap_weighted_xor`. Their arguments are destination, left source, right source and unsigned-32 bit count. The actual return is unsigned 32-bit integer. The harness uses `ctypes.c_uint32` for count and return, explicitly normalizing count before C entry. Qualified weights range from zero to 32,768.

The selected profile is GNU little-endian LP64 with generic software hweight and no fast-multiplier configuration. The helper retains two software hweights, two architecture wrappers, `hweight_long` and four original weighted bitmap definitions. Its lock covers 37 complete original files and 21 unchanged regions totaling 4,269 bytes, including nine definitions totaling 2,626 bytes. Two fresh C compilations must have identical files/text, exact dependencies, two exports and no imports or `DT_NEEDED` entries.

Every actual C call has one physical source-pair allocation. The actual right pointer equals the actual left pointer plus the original relative offset. Input slices are never split into independently copied arrays. C comparison requires that offset to be within the pair capture and divisible by eight, including for zero count.

Both C owners get independent eight-byte alignment projections. Seven reserved bytes per owner are divided into a recorded zero-to-seven-byte prefix and remaining suffix; effective view pointers are aligned. Relative readonly alias geometry is unchanged. HIA-valid nonaligned right offsets are explicitly C-skipped.

C-skipped allocated cases still retain full C before/after owners. Their C argument list and return are `None`, and no C FFI event exists. This avoids fabricating a pointer for an offset outside the capture. Skip reasons distinguish bounded refusal, out-of-capture right offset and unaligned right offset. Synthetic both-null cases allocate no fake roots and never call C.

## Complete backing state and protected boundaries

The unchanged qualified sealed loader, allocation helper, original compilers, prelink gate and complete stack analyzer are reused. Pair and destination are distinct roots on each side. All HIA and C enclosing spans are disjoint across sides. The two readonly slices overlap only within their one physical owner.

Each observation retains actual arguments/return, full roots, alignment bytes, canaries, addresses, view offsets, allocation generations and sealed-file/text identities. The complete pair remains unchanged. Full destination words, including stored padding, are checked independently from the masked weight and unchanged output tail.

Protected cases use a separate child with readonly pair mappings, writable destinations and surrounding `PROT_NONE` pages. HIA logical owners end at the upper guard. C complete padded owners end there; their logical ends may have accessible suffix padding, so the report counts actual logical ends meeting the guard. Projected and unaligned addresses are distinguished explicitly.

The current catalog contains 134,084 ordinary cases, including all 65,536 unsigned byte pairs for each operation; 84 protected allocated cases; 192 both-null metadata cases; ten retained calls; and five incorrect witnesses. Counts are derived again from the frozen catalog. These prospective counts do not assert completed native execution.

Cases also cover exact/partial readonly aliases, nonaligned right offsets, view offsets, complete-word boundaries, stored padding, capture caps, zero-count ordering, full-width right offsets, high count carriers and actual resident 32,768-bit inputs. Synthetic declared extents are metadata-only and are not counted as resident arrays.

## Retained state and deliberately wrong subjects

The retained sequence keeps the same pair and destination owners on both sides across OR, XOR, zero count, refusals, readonly aliases, high count carriers and two caller-byte updates. Saved verification requires previous-after plus caller updates to equal next-before on each side. C state is tracked independently through skipped calls; successful C stores replace only the complete-word range and preserve its retained tail.

Six modules are compiled: the correct source and five wrong subjects. They substitute XOR for OR, substitute OR for XOR, count high padding, truncate the right offset or return a boolean weight. Each has a safe actual native witness. Both exports and all reachable functions remain subject to the original 65,536-byte stack limit in every module.

Native observations are journaled and flushed before verification so failures remain reviewable. Wrong-subject calls have distinct expectations. C is called according to the correct input contract; the right-offset truncation witness is C-skipped because its original full-width offset is not admitted.

## Audited saved replay

Saved verification reconstructs the exact plan and checks all bytes, backing disjointness, shared-source pointers, HIA/C argument shapes, unsigned returns, actual attempt/return events, both byte-pair domains and retained continuations. Both parts must bind the same campaign build/reference and expected local paths.

Twenty-four ordinary and six raw saved-record controls change weights/refusals, unsigned C values, source/output bytes, tails, stored padding, alignment bytes/pointers, alias gaps, raw versus normalized arguments, skipped-call claims, fabricated C publications, owner overlap, loaded text and retained state. These are separate from the five compiled wrong modules.

The unchanged replay audit allows only the original complete-text static decoder. Six modules checked three times require exactly eighteen permitted decoder processes. The guard must finish inactive, with zero rejections and zero new HIA calls, C calls, target-library loads, compilers or guests. Entry guards run before live memory inspection. Original-C saved verification remains file-only.

## Commands, workflow and evidence

Use fresh output directories and original qualified tools:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_weighted_binary_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_weighted_binary_v1_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_weighted_binary_v1_reference.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_weighted_binary_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_weighted_binary_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_weighted_binary_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow restores pinned tools, checks source/model/reference inputs, builds six modules, executes ordinary/protected calls, runs audited replay and retains complete success/failure outputs. Bound inputs stay fixed through qualification; substantive corrections require a fresh campaign.

The final archive must preserve all source snapshots, original tool restoration/capsule identities, compiler/gate logs, actual C builds/dependencies, every observation/event, protected process results, replay audit, separate preflights and full member/mode readback. External host-runtime and tool identities remain explicit. Retention alone does not establish portable restoration. Default integration, guests, destination/input aliases, other machine profiles, native access-order equivalence and whole-kernel completion remain unqualified.
