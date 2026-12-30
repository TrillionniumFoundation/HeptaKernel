# Native Linux bitmap copy and tail qualification — 2026-12-30

**The two additive HIA copy/clear-tail and copy/extend exports passed original-tool compilation, actual original-Linux-C comparison, protected boundaries, retained-state histories and separately audited saved replay.** The helpers preserve source bits below count, clear the remainder of the complete required destination words and preserve all bytes beyond that extent.

This is a bounded little-endian LP64 component qualification. Default runtime adoption, guest integration, source/destination aliasing, other word widths and full Linux replacement remain outside this result. Full Linux acceptance remains **HOLD**.

## Actual terminal results

| Check | Retained result |
| --- | --- |
| Frozen source closure | 114 complete inputs, 1,271,717 bytes |
| Original HIA compiler processes | 21: two subject compilations and one gate compilation for each of seven modules |
| Actual native prelink gate calls | 7 |
| Complete export stack proofs | 14 pass under the unchanged 65,536-byte policy; maximum 18,832 bytes |
| HIA FFI attempts / returns | 9,475 / 9,475 |
| Correct / deliberately incorrect HIA calls | 9,469 / 6 |
| Original C FFI attempts / returns | 6,670 / 6,670 |
| Actual C returns | All void returns recorded as `None` |
| Ordinary catalog | 7,984 HIA cases |
| Retained history | 10 HIA calls, eight C calls, nine address-continuous transitions and three caller byte assignments |
| Protected child | 1,475 HIA / 39 C calls, exit 0 and empty stderr |
| Protected allocated / raw metadata calls | 115 allocated cases / 1,360 both-null metadata cases |
| C logical source and destination ends at guard | Both exact in all 39 protected C calls |
| Aligned C projections | 6,631 calls |
| Sealed library loads | Eight HIA loads and two C loads across ordinary/protected parts |
| Actual incorrect subjects detected | Six |
| Changed saved-observation controls rejected | 26 ordinary controls and six raw-argument controls |
| Audited saved replay | All 9,475 HIA and 6,670 C observations pass |
| Replay execution boundary | Exactly 21 allowed full-text static decodes, zero rejected attempts, and no new target calls, library loads, compilers or guests |

The correct clear-tail export requires 18,688 stack bytes and the correct extend export requires 18,784. The maximum 18,832 belongs to the deliberately incorrect skip-copy variant. All exports remain in the complete graph; no stack policy, gate or source contract was weakened.

The ordinary part contains 8,000 HIA calls: the 7,984-case catalog, ten retained calls and six incorrect witnesses. It makes 6,631 actual C calls. The protected child adds 1,475 HIA and 39 C calls. All 32,290 real attempt/return events and complete before/after backing allocations are retained, together with logical views, actual argument words, enclosing bytes, alignment padding, physical addresses and sealed library/file/text identities.

## Copying, clearing and complete state

The source and destination are separate physical owners. Both original-C owners are also separate from all HIA owners. HIA accepts byte-aligned views; the C bridge projects both effective pointers to eight-byte alignment while retaining all inner padding and unchanged logical offsets. This result does not cover source/destination overlap.

Both incoming scalars independently narrow to unsigned low32 values. Source and destination captured lengths must each be at most 4,096 bytes; both normalized counts must be at most 32,768 bits. All required complete-word extents are admitted before the first store. The adapter copies the complete count-word prefix, then clears bits from count through the end of the complete size-word extent. Source bytes and destination tails outside that extent remain unchanged.

A count greater than size remains valid when both occupy the same last word. The correct HIA campaign contains 262 such successful calls. There are 263 corresponding C calls because the original reference also runs beside the deliberately incorrect same-word-refusal witness. Counts that require more complete source words than destination words are refused before any write.

There are 349 correct HIA/C pure-extension cases with count zero and positive size. They clear destination words without reading source. The correct HIA observations include 3,088 whole-word extensions; the C reference includes 3,090, with two additional comparisons beside deliberately incorrect HIA subjects. A further 5,646 correct-subject/C comparisons start with nonzero source padding that must be cleared. These figures distinguish source preservation, copied payload bits, partial-word clearing, whole extension words and unchanged output tails.

The actual C helpers return void. Every real call keeps its `None` result and real attempt/return events; state comparison supplies the semantic result. No numeric C status is fabricated. There are 2,805 explicit C skips: 1,445 allocated bounded refusals and all 1,360 raw metadata cases. Allocated skipped entries retain `called=false`, `argv=None`, `value=None`, unchanged complete C roots and no C events. Raw cases have no fabricated C record or C allocation.

The ten retained calls reuse the same physical owners. Two explicit caller assignments change destination bytes and one changes a source byte. Saved verification reconstructs both source updates and C destination history, including the two refused operations. This sequence records zero divergent C destination inputs relative to the corresponding HIA states; it does not claim an unobserved divergence.

Protected allocated source owners are read-only and destination owners writable. Complete owners end at `PROT_NONE` boundaries. C whole-owner alignment padding is retained; all 39 admitted protected C calls in this catalog also have both logical ends immediately at the guard. The raw cases have both pointers null and no fabricated allocations. An independent transport check permits only bounded refusal or normalized count and size both zero, preventing a raw call that would require a memory access. Synthetic declared extents are not claims of resident allocations.

The six compiled incorrect sources skip tail clearing, clear only through logical size, skip copying, reject admitted same-word counts, or incorrectly retain the high bits of count or size. All retain their complete control-flow/provider paths and use safe actual witnesses. The 32 saved-record corruption controls are separate file-only checks; they do not execute new wrong targets.

## Original C provenance and recovered host

The reference binds 23 complete original files at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, with 17 unchanged selected regions totaling 1,943 bytes. Five original definitions total 1,093 bytes and include the bitmap helpers plus generic `memcpy` and `memset`. The bridge selects GNU little-endian LP64, exact unsigned-int count prototypes, and actual void returns.

The final campaign builds two fresh byte-identical C libraries, checks both actual dependency sets, exactly two exports and no undefined imports or `DT_NEEDED` dependencies. It records the compiler/linker identities, controlled environment, command arguments and five compiler metadata queries. The final library has 13,544 bytes and SHA-256:

`eb5c58dfd9340da2f5612aeb1ffaef3fbc7679db3ab2b1f611660882d97a555b`

The local executor reset during source preparation, before any copy-tail HIA compilation or native execution. The earlier original-C-only preliminary raw directory was lost. It is not used as retained qualification evidence. Source drafts were reconstructed, checked and saved in a small persistent checkpoint. Every build/native/replay outer process in this bundle identifies the recovered host generation explicitly.

Current `r2` preflights are retained separately: ten model tests with a complete per-bit cross-check and two verified active hash-seed subprocesses, eight reference provenance tests, two fresh preliminary C compilations and deny-all-execution saved verification. The final campaign's two C compilations are separate from those preliminary two. The harness preflight checks 37 Python inputs, six workflow shell blocks and 22 real disjoint/aligned allocation probes without target execution. A further independent per-bit model preflight is explicitly model-only.

The initial independent file-only reader incorrectly expected sorted export names. Its failed command, reader and stderr are retained under `independent-observations-initial/`. The reader was corrected to use the exact declared export order; the complete observation readback then passed under `independent-observations/`. No qualification input changed and neither reader run invoked targets, compilers, decoders or library loads.

## Complete retained evidence

`raw-evidence.tar.xz` contains **1,045 regular members**, **32,443,934 uncompressed file bytes**, and is **5,150,380 bytes** compressed. SHA-256:

`9afd2a3ee9e3df8e536f7c622fb6b20ddefaa95641b16e4599857e0e54c1ccfc`

Every member was reopened and checked against its complete original bytes, mode, size and hash. The manifest records every member, original absolute roots and the special retention/checkpoint sources. The receipt records terminal scope and results. Independent and root review receipts remain outside the archive and do not change its identity.

The archive contains all seven HIA builds and generated wrong sources, every raw HIA/C observation and event stream, final C build/dependencies, protected-child process evidence, audited replay, all 114 bound inputs and snapshots, eleven delivered source/reference/documentation/workflow files, full current preflights and the original execution driver/commands/stdout/stderr. It includes the small persistent three-source recovery checkpoint, the restored ordinary tools and restoration receipt, and the original public capsule and manifest.

This is complete retained evidence. External host Python, GNU compiler/linker/decoder binaries and runtime libraries remain required at their recorded identities and paths. A self-contained restoration package and fresh-location restoration have not been demonstrated.

## Reproduction and adoption

Use fresh output directories and the original qualified compiler paths:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_copy_tail_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_copy_tail_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_copy_tail_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_copy_tail_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The dedicated workflow restores pinned tools, checks sources and models, builds all seven modules, executes ordinary/protected cases, performs audited saved replay and retains complete success or failure outputs. This receipt records the completed local campaign, not a GitHub Actions run. No guest or default-runtime adoption is claimed.
