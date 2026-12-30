# Bounded native Linux bitmap copy, tail clearing and extension

This additive component provides the little-endian 64-bit behavior of the pinned Linux `bitmap_copy_clear_tail` and `bitmap_copy_and_extend` helpers. It copies complete original words, clears the copied partial word's high bits, and clears any remaining destination words required by the requested size. The existing complete HIA copy and range-clear providers remain byte-identical inside the new module.

The native qualification entry point is `tests/test_linux_bitmap_copy_tail_v1_native.py`. Its build, ordinary and protected execution, original-C reference, and audited saved replay are separate stages. Terminal receipts and complete observations determine qualification; source rendering and model tests alone do not establish native execution. This component does not adopt a default runtime or establish full Linux replacement.

## ABI and admission

| HIA export | Logical parameters | Physical ABI words | Return |
| --- | --- | --- | --- |
| `native_linux_bitmap_copy_clear_tail64_v1` | readonly source, mutable destination, raw count | source pointer, source length, destination pointer, destination length, raw count | `0` on success; unsigned encoding of `-22` on refusal |
| `native_linux_bitmap_copy_and_extend64_v1` | readonly source, mutable destination, raw count, raw size | source pointer, source length, destination pointer, destination length, raw count, raw size | Same status |

Both scalars independently narrow to their low unsigned 32 bits. Clear-tail uses the normalized count as the size. The full incoming 64-bit words remain in native observation records; the C bridge records the actual narrowed arguments separately.

The adapter checks the following conditions before the first store:

1. Destination and source captured lengths must each be at most 4,096 bytes, in that order.
2. Both normalized scalars must be at most 32,768 bits.
3. The number of complete count words must not exceed the number of complete size words.
4. The destination must contain all complete size words.
5. The source must contain all complete count words.

A word contains 64 bits and occupies eight bytes. Required source and destination bytes are respectively `8 * ceil(count / 64)` and `8 * ceil(size / 64)`. Every refusal preserves both complete backing allocations, including bytes outside the logical views.

The word-order condition deliberately permits `count > size` when both values fall within the same last word. It prevents the unsigned subtraction in the original extension helper from requesting an invalid negative number of whole words. This contract is broader than a `count <= size` condition and narrower than arbitrary counts outside the bounded captured storage.

| Operation and normalized inputs | Required source / destination bytes | Result within the admitted destination |
| --- | --- | --- |
| Clear-tail, count 0 | 0 / 0 | No access |
| Clear-tail, count 65 | 16 / 16 | Copy two words, preserve bits 0–64, clear bits 65–127 |
| Extend, count 0 and size 65 | 0 / 16 | Clear all 128 destination bits without reading source |
| Extend, count 63 and size 1 | 8 / 8 | Preserve source bits 0–62 and clear bit 63 |
| Extend, count 64 and size 65 | 8 / 16 | Copy the first word and clear the second word |
| Extend, count 65 and size 64 | 16 / 8 | Refuse before any store |

After admission, the adapter calls the complete existing copy provider with normalized count, then the complete existing clear provider over `[count, 64 * ceil(size / 64))`. The checked word order guarantees a nonnegative clear length. All arithmetic is bounded by the stated limits. No source bytes change, and destination bytes after the complete required extent remain unchanged.

## Original Linux reference

`tests/linux_bitmap_copy_tail_v1_reference.py` retains exact original regions from the dedicated source lock at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The lock binds 23 complete original files and 17 unchanged regions totaling 1,943 bytes. Five original definitions total 1,093 bytes: the bitmap copy helpers and their selected generic `memcpy` and `memset` dependencies. The bridge selects GNU little-endian LP64 with original `unsigned long` words and generic memory functions.

The two exported C wrappers only call the selected original helpers:

```c
void oracle_bitmap_copy_clear_tail(unsigned long *dst,
                                  const unsigned long *src,
                                  unsigned int count);
void oracle_bitmap_copy_and_extend(unsigned long *dst,
                                  const unsigned long *src,
                                  unsigned int count,
                                  unsigned int size);
```

Both actual C returns are void. The FFI retains `None`, records a real attempt and return event, and compares complete destination state. It does not invent a zero C status or compare a void return with the HIA status. A skipped C entry also has no scalar value, but its explicit `called=false`, absent arguments and absent events distinguish it from an actual void call.

The reference builder performs two fresh compilations, checks their byte identity, records actual dependencies and the controlled compiler environment, and checks exactly two exports with no undefined imports or `DT_NEEDED` dependencies. The final native campaign builds its own C pair. Earlier provenance builds remain separately labeled and never substitute for campaign execution.

## Physical roots, alignment and protected memory

Each allocated case has two distinct physical owners: role zero is the readonly source and role one is the mutable destination. Their complete backing spans, including enclosing bytes, must be disjoint. All HIA owners must also be disjoint from the C-side copies. This qualification does not cover source/destination aliasing; the selected original `memcpy` contract requires the disjoint transport used here.

HIA views support byte alignment. Both effective C pointers are projected to eight-byte alignment by placing the same logical root inside seven extra observed bytes. The logical offsets and contents remain unchanged, while the actual addresses and inner prefix/suffix padding are retained. An unaligned HIA call is explicitly labeled as an aligned C projection. Every before/after record contains the whole physical backing, not only the bytes requested by the operation.

Protected allocated cases run in a separate child process. Source owners are mapped read-only; destination owners are writable. Complete HIA owners end at real `PROT_NONE` boundaries. Complete padded C owners also end at guards, but the logical C root may have up to seven inner suffix bytes before the guard. Replay counts actual zero-suffix C calls separately before claiming an exact logical-end guard. The child command, stdout, stderr, process-group shutdown, exit status and complete observations are retained.

Raw metadata cases have both pointers null and no fabricated backing allocations. The harness independently checks that the metadata either fails bounded admission or normalizes to count and size both zero. An admitted operation with an actual memory access is rejected by the transport before invoking the target. These cases preserve full-width lengths and scalars without allocating their synthetic declared extents. Original C is skipped for all raw null cases.

For allocated refusals, C is skipped and its complete roots must remain unchanged. The C argument list and result are `None`, and no C attempt/return events are fabricated. Accepted allocated calls always use actual aligned C entry points, including count zero with a positive extension size and admitted same-word `count > size` cases.

## Catalog, histories and incorrect subjects

The frozen catalog supplies ordinary cases, protected boundary cases, raw metadata cases, retained histories and safe witnesses for separately compiled incorrect modules. It covers source and destination extents, word and bit boundaries, byte patterns, independently narrowed scalar carriers, empty copies, partial tails and extension words. The native verifier regenerates that exact ordered plan and rejects missing, extra, reordered or substituted observations. Unit tests enforce deterministic catalogs under two real hash-seed processes.

Retained cases reuse physical owners. Explicit caller byte assignments are applied between calls, and replay checks each previous-after to next-before transition and the original allocation generation. C destination history is reconstructed independently across skipped entries. Readonly source state, destination data, unchanged tails, alignment padding, canaries and addresses all remain part of the history.

Each incorrect module is compiled by the same original toolchain and loaded as a separately sealed library. The catalog specifies its exact incorrect return and whole-state outcome, and its actual safe witness must differ from the correct behavior. These are real wrong-subject executions, distinct from the changed saved-observation controls.

Saved controls cover HIA status, fabricated C scalar returns, copied bits, source preservation, uncleared source padding, unzeroed extension words, untouched destination tails, alignment, independent count/size normalization, same-word admission, skipped-call claims, physical owner separation, sealed text, retained addresses/caller updates/C state, and all six raw argument categories. They mutate saved observations only and must be rejected without loading or invoking target libraries.

## Original build and audited replay

Every correct or incorrect module uses the restored original ordinary compiler and native prelink gate. Two subject compilations must agree, the gate is built and actually called, and every declared export receives its complete original machine-code graph and stack proof under the unchanged 65,536-byte policy. No alternate compiler, reduced graph, removed export or weakened stack limit is admitted.

The source closure includes the complete HIA generator inputs, pinned original C inputs, catalog and tests, harness, documentation, workflow, unchanged sealed loader/replay support, and non-Python prelink/disjoint/stack-policy inputs. Their bytes and modes are snapshotted and checked before and after the campaign. All loaded subject and reference libraries use the unchanged sealed-file transport; complete file/text identities are checked around each actual call.

The top-level campaign binds the exact build and original-C reference to both ordinary and protected parts. Report paths must remain campaign-local; an independently valid part from another campaign cannot be substituted. Before claiming success, replay reads every complete root, actual argument word, return value, attempt/return event and source/library binding.

A separate saved-replay command activates the unchanged execution audit. It permits only the exact original whole-text static decoder subprocess for each bound HIA module: three decodes per module across the campaign and two parts. It rejects new subject/C entries, dynamic loads, compilers, guests and alternate subprocess paths. A successful receipt requires the exact decoder inventory, zero rejected attempts and a completed inactive audit scope. No new target calls are made during saved replay.

## Running and retaining the campaign

Use fresh output directories and the original qualified tools:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_copy_tail_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_copy_tail_v1_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_copy_tail_v1_reference.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_copy_tail_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_copy_tail_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_copy_tail_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow restores the pinned public compiler capsule, checks source and model/reference inputs, builds all subjects, runs ordinary/protected observations, performs audited replay and retains success or failure evidence. Native receipts state actual counts, stack requirements, projection and guard geometry, process outcomes and scope; this document does not promote a planned count to an observed result.

A durable evidence bundle retains complete builds, generated wrong sources, all raw observations and event streams, final reference builds and dependencies, protected process evidence, replay audit events, full input snapshots and tool-restoration records. Full archive byte/mode readback is required. External host runtime and GNU tool identities remain dependencies; complete retained evidence is not a claim of self-contained or fresh-location restoration.

The bounded component result does not claim identical native access order, guest execution, default runtime adoption, arbitrary source/destination overlap, other word widths, or full Linux-kernel equivalence. Full Linux acceptance remains `HOLD`.
