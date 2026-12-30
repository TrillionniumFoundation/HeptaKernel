# Native Linux weighted bitmap OR/XOR qualification — 2026-12-30

**Both additive HIA weighted bitmap exports passed original-tool compilation, actual comparison with the pinned original Linux C implementations, protected memory boundaries, retained-state histories and audited saved replay.** Each operation writes complete original 64-bit words and returns the count of set bits within the logical bit range.

This result covers the bounded little-endian LP64 component and its selected generic software hweight configuration. Default runtime adoption, guest integration, other word widths and complete Linux replacement remain outside this result. Full Linux acceptance remains **HOLD**.

## Actual results

| Check | Retained result |
| --- | --- |
| Frozen source closure | 127 complete inputs, 1,399,688 bytes |
| Original HIA compiler processes | 18: two subject compiles and one gate compile for each of six modules |
| Actual native prelink gate calls | 6 |
| Complete export stack proofs | 12 pass; maximum 13,360 bytes under the unchanged 65,536-byte policy |
| HIA attempts / returns | 134,375 / 134,375 |
| Correct / deliberately incorrect HIA calls | 134,370 / 5 |
| Original Linux C attempts / returns | 132,655 / 132,655 |
| Original C return type | Actual unsigned 32-bit weights |
| Ordinary catalog | 134,084 cases, including all 65,536 unsigned byte pairs for each operation |
| Retained sequence | 10 calls, 9 address-continuous transitions and 2 caller byte updates |
| Protected child | 276 HIA calls and 44 C calls; exit 0 with empty stderr |
| Protected allocated / raw metadata calls | 84 allocated cases and 192 both-null metadata cases |
| Actual readonly input aliases | 1,078 HIA / 426 C calls |
| Explicit aligned C projections | 132,607 |
| Protected C logical pair / destination ends at guard | 44 / 44 of 44 C calls |
| Sealed library loads | Seven HIA and two C loads across both parts |
| Actual compiled incorrect witnesses | Five |
| Changed saved-observation controls | 24 ordinary and six raw controls rejected |
| Audited saved replay | All 134,375 HIA and 132,655 C observations pass |
| Replay execution boundary | 18 permitted complete-text static decodes; zero rejected attempts or new target calls, loads, compilers or guests |

The correct OR export requires 13,168 stack bytes; the correct XOR export requires 13,264. The maximum 13,360 belongs to the deliberately incorrect padding-count variant. Both exports of every module remain in the complete graph; no stack limit or admission gate was changed.

The ordinary part contains 134,099 HIA and 132,611 original-C calls. The protected part adds 276 HIA and 44 C calls. Complete backing allocations, canaries, inner alignment padding, logical views, actual addresses and ABI words, sealed-file/text identities and before/after bytes accompany every record. All 534,060 actual attempt/return events are retained.

## Whole words, logical weights and actual aliases

The HIA exports share a captured readonly pair owner and a separate writable destination owner. The left source begins at the pair view; the right uses the full 64-bit offset within that same view. Source ranges may overlap partially or exactly. Complete backing spans of the pair and destination remain disjoint, and HIA owners are disjoint from the C-side copies. Source/destination aliasing is not qualified.

The observations include 285 exact and 793 partial HIA source aliases. Actual C calls include 285 exact and 141 partial aliases. C left and right pointers retain the real same-owner address difference. Both C source pointers and the destination pointer are eight-byte aligned. Whole-owner projections retain zero-to-seven bytes of observed inner padding, with each source offset unchanged.

The normalized logical count is the low 32 bits of the HIA count argument. Nonzero counts admit all complete original words within 32,768 bits before any write. The source-pair and destination extent caps are 8,192 and 4,096 bytes. On admitted zero counts the operation performs no access; HIA ignores the right offset only after checking those caps. All bounded refusals preserve every byte.

For partial last words, destination data retains the source-derived high padding bits exactly. Only the returned weight excludes bits beyond the logical count. Full output tails, source bytes and enclosing bytes are checked separately. C returns use the actual unsigned-int ABI and are compared with HIA weights.

The largest observed correct weight is 32768.

There are 1,720 C skips: 639 bounded-refusal, 192 raw, 99 right-outside-capture, 790 unaligned-right-offset. A skipped C record retains complete C owners with `called=false`, `argv=None` and `value=None`. It constructs no out-of-capture right pointer and performs no C entry. The 192 raw cases use two null pointers with synthetic full-width metadata; they cover refusal or normalized-zero no-access behavior, not resident arrays of those declared sizes. They have no fabricated backing allocations or C calls.

The ten retained calls reuse the same physical allocations and apply two explicit destination-byte updates. Replay verifies all nine previous-after to next-before transitions and reconstructs C destination state independently across skips. This particular sequence records 0 inputs with a C destination different from the corresponding HIA destination; it does not claim an unobserved divergent history.

Protected allocated HIA owners end at real `PROT_NONE` boundaries; the readonly pair is mapped read-only and the destination remains writable. Each complete padded C owner also ends at the guard, but its logical end can have accessible inner suffix padding. Only the counts in the table claim a C logical end directly at the guard. Value/state equality and these boundaries do not establish identical native access order.

The five separately compiled wrong modules use XOR for OR, OR for XOR, count padding bits, truncate the right offset, or reduce weight to a boolean. Their safe witnesses are actual native calls with independently predicted incorrect results. The 30 changed saved-record controls are separate: they check weights, unsigned C ABI, readonly bytes, writes/tails/padding, alignment, actual alias delta, full-width HIA words, normalized C counts, skipped calls, owner separation, sealed text and retained-state continuity.

## Original Linux reference and provenance

The reference retains 21 byte-exact original regions totaling 4,269 bytes from 37 complete pinned files at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Nine original definitions include the software hweights, architecture wrappers, `hweight_long` and four weighted bitmap function regions. The bridge selects 64-bit little-endian `unsigned long`, with `CONFIG_ARCH_HAS_FAST_MULTIPLIER` undefined. No handwritten weighted bitmap algorithm replaces those original regions.

The final campaign performs two fresh, byte-identical C compilations and five compiler metadata queries. It checks both actual dependency sets, exactly two exports, no undefined symbols and no `DT_NEEDED` dependency. The final library is 13,648 bytes with SHA-256:

`ad87ee5d5703cc40ef345505c4eadbf2003cf0658d835fc193465f7c94157bf6`

The final C build is retained under `native/linux-reference/`. The preliminary two-compile provenance build is separate under `reference-preflight-build/` and is not substituted for campaign proof. Eight source/provenance tests and a deny-all-execution saved-verification preflight are retained. The independent per-word model preflight covers the full catalog but remains explicitly model-only.

## Complete retained evidence

`raw-evidence.tar.xz` contains **973 regular members**, **124,676,649 uncompressed file bytes**, and is **24,166,316 bytes** compressed. SHA-256:

`deb61780be1e0bdc15d63eaed2937366413818a05dc5c5ab91aa4d2c27a1f3e3`

The archive is published as three byte-exact parts because the GitHub connector limits each MCP request body to 16 MiB, including base64 encoding. `archive-parts.json` records each part's name, offset, byte length and SHA-256. This changes only transport packaging; the concatenated archive has the unchanged identity above. A fresh local assembly matched all 24,166,316 original bytes. The independent reader assembles the parts in memory and reads every member without relying on a local unsplit copy.

To obtain the ordinary tar archive after downloading this directory:

```sh
/usr/bin/python3 -I -S -B restore-archive.py
```

The script verifies all parts and the complete archive before creating the output. An existing differing destination is refused. An identical existing destination is retained. Archive assembly alone does not test restoration of the external host tools or an entire campaign at fresh paths.

Every member was reopened and compared with its complete original bytes, mode, size and hash. `manifest.json` records all members and original absolute roots; `receipt.json` records terminal results and scope. Independent and root receipts remain outside the archive and do not change its identity.

The archive retains six complete HIA builds and generated incorrect sources, all observations/events and protected-child evidence, final/preliminary C builds, audited replay, all 127 source bindings and snapshots, eleven delivered source/reference/documentation/workflow files, execution driver/commands/stdout/stderr, ten model tests with two actual hash-seed subprocesses, the independent model preflight, 37 Python syntax checks and six CI shell syntax checks. The public ordinary-tool capsule and manifest, restored compiler files and restoration receipt are also retained.

This is complete retained evidence. External host Python, GNU compiler/linker/decoder binaries and runtime libraries remain required at their recorded identities and paths. A self-contained restoration package and fresh-location restoration have not been demonstrated.

## Reproduction

Use fresh output directories; the checked CI workflow restores pinned original tools and retains success or failure artifacts:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_weighted_binary_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_weighted_binary_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_weighted_binary_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_weighted_binary_v1_native.py --replay NATIVE/report.json --output REPLAY
```

This receipt records the completed local campaign, not a GitHub Actions run. Saved replay admits exactly eighteen complete-text static decodes, three per module, and denies new subject entries or loads. It neither recompiles nor invokes the HIA or C functions.
