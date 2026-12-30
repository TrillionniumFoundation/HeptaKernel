# Native Linux bitmap parser qualification — 2026-12-30

**The additive `native_linux_bitmap_parse64_v1` component passed complete original-tool compilation, actual native execution against the unchanged Linux parser and its dependencies, protected boundaries, retained partial-error state and audited saved replay.** The HIA source retains byte-exact copies of the existing HIA hexadecimal decoder and bitmap-clear helper.

The result covers a bounded little-endian LP64 parser. Default runtime adoption, guest integration, other word/endian configurations, input/output aliasing and complete Linux replacement remain outside this result. Full Linux acceptance remains **HOLD**.

## Actual results

| Check | Final r2 qualification |
| --- | --- |
| Frozen source closure | 127 complete inputs, 1,678,682 bytes |
| Original HIA compiler processes | 21: two subject compilations and one gate compilation for each of seven modules |
| Actual native prelink gate calls | 7 |
| Complete export stack proofs | All seven pass at 24,496 bytes under the unchanged 65,536-byte limit |
| HIA FFI attempts / returns | 6,782 / 6,782 |
| Correct / deliberately incorrect HIA calls | 6,776 / 6 |
| Original Linux C FFI attempts / returns | 5,765 / 5,765 |
| Original C parse errors actually executed | 3,688 |
| C error calls with partial bitmap writes | 1,392 |
| Ordinary catalog | 6,163 cases |
| Persistent sequence | Ten calls, nine transitions and 290 caller-byte assignments between calls on each side |
| Protected child | 603 HIA calls, 88 C calls, exit 0 and empty stderr |
| Protected allocated / both-null metadata calls | 103 / 500 |
| Actual C input-prefix calls | 5,765 |
| Explicit aligned C bitmap projections | 4,973 |
| HIA bitmap pointers not divisible by eight | 5,422 calls |
| Protected C logical text and bitmap ends at the guard | All 88 C calls |
| Sealed library loads | Eight HIA loads across ordinary/protected parts; two C loads |
| Compiled incorrect variants detected | Six |
| Changed saved-observation controls rejected | 22 ordinary and six raw-argument controls |
| Audited saved replay | All 6,782 HIA and 5,765 C observations pass |
| Replay execution boundary | Exactly 21 admitted full-text static decoder processes; zero rejected attempts or new target calls, library loads, compilers or guests |

The ordinary part executes 6,179 HIA calls: 6,163 catalog cases, ten retained calls and six incorrect witnesses. It makes 5,677 original-C calls. The protected part makes 603 HIA and 88 C calls. The correct HIA export's body frame is 6,792 bytes; the complete reachable call graph requires 24,496 bytes. The same whole-graph stack result holds for all six incorrect modules.

There are 1,017 C skips: 517 allocated metadata/source-capture refusals and all 500 both-null synthetic cases. An admitted parser error is not a reason to skip original C. Its actual signed return and complete partially changed bitmap are recorded. The 500 raw cases pass both addresses as zero and perform no memory access; 48 return success on the empty normalized path and 452 refuse. Their declared lengths are metadata probes, not resident arrays.

## Parsing, data and physical boundaries

The campaign covers every input byte from 0 through 255 in five positions at three selected capacities, delimiters and terminators, original `0xA0` whitespace, top-chunk padding bits, full-word and source boundaries, offsets, raw high carrier bits, maximum 4,096-byte bitmap owners and 32,768-bit masks. Maximum token strings and output masks are real resident allocations. The journal also retains 388 buffer-length carriers and 191 mask-bit carriers with nonzero upper 32 bits.

HIA preserves the original right-to-left chunk order, consumed ninth nonhexadecimal byte, source termination and short-input clearing. Parse failures preserve already-written low u32 chunks; final high-bit overflow is detected after the last u32 store. A correct HIA call is compared with the sign-extended actual `int32` C return and with the complete actual C bitmap. The six deliberately incorrect calls have separate wrong-state expectations and are detected as differing from the correct result.

Each actual C input has a real preceding byte in the same owner, including empty/zero-count calls, because the original parser forms `start - 1`. C receives explicit unsigned-32 buffer length and signed-32 mask-bit arguments. Negative normalized mask-bit counts are excluded by bounded admission. HIA retains its original full 64-bit argument carriers in the journal.

All C bitmap pointers are eight-byte aligned. The unchanged allocation helper is used with an explicitly recorded prefix and zero-to-seven-byte bitmap alignment padding. Full text/bitmap roots, padding, canaries, physical spans and actual argument addresses are checked. The two HIA roots, two C roots and their enclosing allocations remain disjoint.

Protected text mappings are read-only and bitmap mappings writable. Every actual protected C call in this catalog has both logical roots ending at `PROT_NONE`. The general transport records any suffix padding separately and only counts actual logical ends meeting the guard. It does not equate arbitrary aligned projections with unaligned HIA addresses or identical access order.

The retained sequence keeps the same four owners through success, partial parse errors, two skipped-C refusals, caller input changes and later clearing. Saved verification checks exact previous-after plus caller assignments equals next-before, including enclosing bytes, prefixes, padding and allocation generations. It does not reset the bitmap between retained calls.

The six compiled wrong subjects omit nonbreaking whitespace, reject the consumed ninth nonhex byte, overwrite the first chunk, ignore high-bit overflow, retain unnormalized mask-bit counts or skip tail clearing. Their actual safe native witnesses are separate from the 28 changed saved-record controls. Those controls cover signed return handling, partial-write erasure, root bytes, tails, C prefixes/padding, alignment, normalized versus full-width arguments, both kinds of C eligibility, physical overlap, loaded text and retained-state changes.

## Original C reference

The dedicated source lock binds 33 complete original files at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The reference keeps 84 selected regions byte-for-byte, totaling 17,866 bytes, including sixteen original functions totaling 4,575 bytes and the original `_ctype` table. Its ABI-only wrapper calls the original `bitmap_parse` entry and its original dependencies.

The profile uses little-endian 64-bit `unsigned long`, 32-bit `int`/`unsigned int`, generic non-atomic bit operations, disabled branch profiling, `-fno-strict-aliasing` and `-fno-strict-overflow`. No handwritten C parser or substitute dependency is used.

The final campaign builds two identical C libraries, with exact single-unit compiler dependency sets, one export (`oracle_bitmap_parse`), no undefined imports and no `DT_NEEDED` entries. The library is 13,720 bytes with SHA-256:

`dccec7de77e925b0f4e0192260d8597761795410b09c4bf472bde037c58bff45`

The final reference is retained under `native/linux-reference/`. A separate earlier provenance build is retained under `reference-preflight-build/`; both have two C compilations and five GCC metadata queries. The archive therefore records four C compilations and ten metadata queries across two distinct builds. The preliminary build is not substituted for final qualification. Eight reference provenance tests and the exact file-only verification audit are retained.

## Preserved failed r1 build

The first attempt compiled and gated the correct module and five incorrect modules. The first compilation of `skips-tail-clear` then returned exit 2 with empty stdout/stderr. That wrong-source mutation had removed the only edge to its clear-tail block. The catalog was corrected to pass zero as the clear count while retaining the existing blocks and helper call; the same witness and wrong-outcome model remain in use. The correct HIA source, ABI, native harness, original tools and reference were unchanged.

The entire failed build, original 127-input snapshots, old preflights, failed source, empty compiler captures and exact retained tool terminal are included. Its actual counts are **19 compiler attempts: 18 completed and one failed**, with **six completed gate calls** and **zero parser subject calls**. These are historical failure evidence, not final qualification.

After the catalog correction, a fresh r2 source preflight and all seven module builds ran. The final qualification uses **21 successful compiler processes and seven gates**. Across the retained failed and successful builds, there are **40 HIA compiler attempts and thirteen gate calls**. No failed attempt is hidden in the successful count, and no successful r1 module replaces an r2 build.

## Complete retained evidence

`raw-evidence.tar.xz` contains **1,257 regular members**, **38,238,879 uncompressed file bytes**, and is **5,606,840 bytes** compressed. SHA-256:

`fdc806288ed893bff747bee2a972cf58ce15ffc11297f4cf5c841a43e620980e`

Every member was reopened and compared with its complete original bytes, mode, size and hash. `manifest.json` records every member and the original absolute roots. `receipt.json` summarizes the terminal counts and scope. Independent and root readback files remain outside the archive and preserve its identity.

The archive contains the full r2 builds, generated wrong sources, complete native observations/events, all backing-memory states, protected-child process evidence, final C source/build/dependency records, the replay audit journal, all 127 bound inputs and snapshots, and twelve delivered source/reference/documentation/workflow files. It also includes twelve model tests with two actual hash-seed subprocesses, static validation of 37 Python inputs and six shell blocks, and a separate independent suffix-grammar/per-word-mask model preflight. That independent model's initial driver assertion typo and corrected successful run are both retained; no candidate input changed for that correction. The independent preflight remains explicitly model-only.

Restored original tools and their restoration receipt are included with the original public capsule/manifest from `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/`. That capsule is 1,320,364 bytes with SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. The original compiler, full export graph and 65,536-byte stack gate remain unchanged.

## Reproduction and limits

Fresh output directories are required. Exact commands, source identities, compiler environments and original paths are retained:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_parse_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parse_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parse_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parse_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The workflow restores pinned tools, checks source/model/reference inputs, builds all seven modules, executes ordinary/protected calls, runs audited saved replay and retains full success or failure outputs. This receipt records local execution and does not claim a GitHub Actions run.

This is complete retained evidence. Host Python, GNU compiler/linker/decoder binaries and runtime libraries remain externally required at their recorded paths and identities. No self-contained or fresh-location restoration has been demonstrated. Native access-order equivalence, aliases, default-runtime adoption, guest execution and whole-kernel completion are not claimed.
