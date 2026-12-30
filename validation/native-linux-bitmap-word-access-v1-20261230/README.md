# Native Linux bitmap word access qualification — 2026-12-30

**The four additive HIA bitmap word-access exports passed original-tool compilation, actual execution against the pinned original Linux C functions and macros, protected memory boundaries, retained-state sequences and audited saved replay.** The campaign includes read64, write64, get8 and set8. Full-width read data is published through an eight-byte little-endian result view; the HIA return word remains a separate status.

This qualification covers the bounded component under the selected little-endian LP64 configuration. Default runtime adoption, guest integration, other word widths and complete Linux replacement remain outside this result. Full Linux acceptance remains **HOLD**.

## Actual results

| Check | Retained result |
| --- | --- |
| Frozen source closure | 89 complete inputs, 1,087,165 bytes |
| Original HIA compiler processes | 18: two subject compilations and one gate compilation for each of six variants |
| Actual native prelink gate calls | 6 |
| Complete export stack proofs | 24 pass under the unchanged 65,536-byte limit; maximum 12,784 bytes |
| HIA FFI attempts / returns | 19,026 / 19,026 |
| Correct / deliberately incorrect HIA calls | 19,021 / 5 |
| Original Linux C FFI attempts / returns | 18,301 / 18,301 |
| C scalar / void returns | 4,971 unsigned 64-bit values / 13,330 actual void returns |
| Ordinary catalog | 18,648 calls, including four explicit full-u64 result values |
| Persistent sequence | 12 calls, 11 retained-address transitions and three caller updates |
| Protected child | 361 HIA calls, 106 C calls, exit 0 and empty stderr |
| Protected allocated / metadata-only calls | 224 allocated-root cases and 137 synthetic null-bitmap metadata cases |
| HIA map pointers not divisible by eight | 16,393 calls |
| Explicit aligned C projections | 15,930 calls |
| Protected C logical bitmap end at the guard | 86 of the 106 C calls |
| Sealed library loads | Seven HIA loads across the ordinary/protected parts; two C loads |
| Compiled incorrect variants detected | Five |
| Changed saved-observation controls rejected | 19 ordinary controls and three raw-argument controls |
| Audited saved replay | All 19,026 HIA and 18,301 C observations pass |
| Replay execution boundary | Exactly 18 permitted complete-text static decoder processes; zero rejected attempts or new target calls, library loads, compilers or guests |

The correct module's required stacks are 10,672 bytes for read64, 9,904 for write64, 12,688 for get8 and 11,920 for set8. The maximum of 12,784 belongs to a deliberately incorrect get8 module. No export was removed from the graph and no stack limit was changed.

The ordinary part contains 18,665 HIA calls: the catalog, the twelve retained calls and five incorrect witnesses. It makes 18,195 original-C calls. The protected part contains 361 HIA calls and 106 C calls. All complete backing allocations, enclosing bytes, logical views, actual addresses and argument words, before/after values, sealed-file/text identities and FFI attempt/return events are retained.

## Data, state and boundary checks

Read and get8 return unsigned values from the C reference. The harness compares those values with the actual first eight HIA result bytes, separately checking HIA status. Successful full-width reads include zero, all ones, bit 63 alone and the bit pattern also used for the HIA `-22` refusal status. This distinguishes valid data from status without narrowing the result.

The C write and set8 signatures are void. Their actual FFI returns remain `None`; the harness compares complete map state and does not invent a C status. C has no result-view argument. An independently allocated unused C result root is retained and checked, including its separate history across the twelve-call sequence. Three explicit caller updates are applied on both sides; ten retained calls begin with C result bytes that differ from the HIA result bytes because earlier HIA reads published a value. Replay reconstructs this history instead of copying HIA output into the unused C root.

The HIA implementation admits the complete one or two original 64-bit bitmap words before access. All refusal bytes and output tails remain unchanged. Two physical roots are kept disjoint in each case; their complete backing spans are also disjoint from the C-side allocations. This campaign does not qualify bitmap/result aliasing.

All C bitmap pointers are eight-byte aligned. The harness keeps the original allocation helper unchanged and records a zero-to-seven-byte inner prefix plus the remaining alignment padding. An unaligned HIA call therefore has an explicitly labeled aligned C projection. These bytes are observed with the entire owner. In protected allocated cases the HIA logical map and output end at a `PROT_NONE` boundary. The complete C padded owner ends at that boundary, but its logical map may have up to seven accessible padding bytes after it; only the actual 86 zero-suffix C calls claim a logical-map end immediately at the guard. Read-only maps are used for read/get8, while write/set8 maps and result roots remain writable.

There are 725 original-C skips: 588 allocated bounded-refusal cases and all 137 synthetic raw-pointer cases. The raw cases pass a null bitmap pointer with full-width declared metadata and retain a real eight-byte result backing. They qualify metadata/refusal or no-access behavior, not allocations of the synthetic declared sizes. The original C is never invoked on those raw pointers.

The original read API documents widths outside 1–64 as undefined. Its pinned implementation returns zero there; 337 allocated read calls record this implementation-only behavior. The adapter documents the same distinction. Value/state comparison and guard boundaries do not establish identical native access order.

The five independently compiled wrong subjects truncate get8's start, admit a partial bitmap word, drop the read bit offset, clear neighboring bits on write, or truncate write width. Their witnesses are safe actual native executions. They are separate from the 22 changed saved-record controls, which check status/data separation, unsigned and void C returns, published bytes, map updates, tails, unused C output, canaries, padding, alignment, physical disjointness, full-width arguments, skipped-call claims, sealed text and retained-state continuity.

## Original C reference and provenance

The reference retains twelve exact original regions, including the two bitmap function bodies and two public get/set macros, from the pinned Linux files at commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The selected original regions total 3,781 bytes: 1,294 function bytes, 178 public-macro bytes and their original dependencies. The checked bridge selects little-endian 64-bit `unsigned long`, pointer and `size_t`, with branch profiling disabled. No handwritten bitmap algorithm replaces the original functions.

The final campaign builds two byte-identical C libraries, records each actual single-translation-unit dependency set, and checks exactly four exports with no imports or `DT_NEEDED` entries. The final library is 13,552 bytes with SHA-256:

`9c5f9910fe200b493f6f752233b5a451b6a47654b19ff06db2a4fcabd9b0d970`

The qualification reference is retained under `native/linux-reference/`. The preliminary provenance build remains separate under `reference-preflight-build/`; each build has two C compilations and five compiler metadata queries. The preliminary outputs are not substituted for the final campaign. Seven provenance tests and the original file-only verification audit are also retained.

## Complete retained evidence

`raw-evidence.tar.xz` contains **706 regular members**, **34,950,136 uncompressed file bytes**, and is **6,517,936 bytes** compressed. SHA-256:

`88aa4d79220c94443bb75cea7645c03c7245f09f95163901af2398c2bdff1c15`

Every member was reopened and compared with its complete original bytes, mode, size and hash. `manifest.json` records all members and original absolute roots. `receipt.json` records the terminal results and scope. Additional independent and root readback receipts remain outside the archive and do not change its identity.

The archive includes six complete HIA builds and their generated incorrect sources, compiler and gate logs, every HIA/C observation and event stream, protected-child process evidence, final C builds/dependencies, the audited replay journal, all 89 bound inputs and their snapshots, and the ten delivered source/documentation/workflow files. It includes ten model tests with terminal output and a regression using two actual hash-seed subprocesses, static validation of 37 Python inputs and six workflow shell blocks, and a separate independent word-level model preflight. That independent preflight is explicitly model-only; the actual native campaign is recorded separately.

Restored ordinary tools and their restoration receipt are retained, together with the original public capsule and manifest from `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/`. The capsule is 1,320,364 bytes with SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`.

## Reproduction and limits

The exact inputs, original tools, host runtime identities, compiler environments, command arguments and original output paths are retained. Use fresh output directories:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_word_access_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_word_access_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_word_access_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_word_access_v1_native.py --replay NATIVE/report.json --output REPLAY
```

The new workflow restores pinned tools, checks source/model/reference inputs, builds the six variants, runs ordinary/protected observations, performs audited replay and retains outputs on success or failure. This receipt records the completed local campaign, not a GitHub Actions run.

This is complete retained evidence. Host Python, GNU compiler/linker/decoder binaries and runtime libraries remain externally required at their recorded identities and paths. A self-contained restoration package and fresh-location restoration have not been demonstrated. Default runtime adoption, guest execution and whole-kernel equivalence are not claimed.
