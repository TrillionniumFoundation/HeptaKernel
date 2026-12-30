# Native Linux bitmap list parser qualification — 2026-12-30

**The additive HIA `bitmap_parselist` entry passed original-tool compilation, complete linked-stack policy, actual original-Linux-C comparison, protected boundaries, retained state and separately audited saved replay.** The component preserves original region ordering and error-state writes after bounded metadata and captured-NUL admission.

This is a bounded little-endian LP64 component qualification. Default runtime adoption, guest integration, overlapping source/destination owners, newline-only captures without a NUL, other word widths and full Linux replacement remain outside this result. Full Linux acceptance remains **HOLD**.

## Actual terminal results

| Check | Retained result |
| --- | --- |
| Final frozen source closure | 122 complete inputs, 1,669,697 bytes |
| Original HIA compiler processes | 24: two subject compilations and one gate compilation for each of eight modules |
| Actual native prelink gate calls | 8 |
| Complete export stack proofs | 8 pass under the unchanged 65,536-byte policy; maximum 30,784 bytes |
| Correct export stack | 30,400 bytes |
| HIA FFI attempts / returns | 3,280 / 3,280 |
| Correct / deliberately incorrect HIA calls | 3,273 / 7 |
| Original C FFI attempts / returns | 2,730 / 2,730 |
| Actual C return prototype | Signed int32, then sign-extended to the HIA unsigned 64-bit result |
| Ordinary catalog | 2,951 HIA cases / 2,654 C calls |
| Retained history | 10 HIA calls / 9 C calls, 9 continuous transitions and 46 caller source-byte assignments |
| Protected child | 312 HIA / 60 C calls, exit 0 and empty stderr |
| Protected allocated / raw metadata | 154 allocated cases / 158 both-null cases |
| C logical source and bitmap ends at guard | Both exact in all 60 protected C calls |
| Aligned C projections | 2,314 actual C calls |
| Original C calls returning an error | 2,089 |
| Error calls with changed bitmap state | 2,000 |
| Error calls retaining a committed region | 259 |
| Sealed library loads | 9 HIA loads and 2 C loads across ordinary/protected parts |
| Actual deliberately incorrect subjects detected | 7 |
| Changed saved-observation controls rejected | 28 ordinary controls and 5 raw-argument controls |
| Audited saved replay | All 3,280 HIA and 2,730 C observations pass |
| Replay execution boundary | Exactly 24 allowed full-text static decodes, zero rejected attempts, and no new target calls, library loads, compilers or guests |

The ordinary part contains 2,968 HIA calls: the 2,951-case catalog, ten retained calls and seven incorrect witnesses. It makes 2,670 original C calls. The protected child adds 312 HIA and 60 C calls. All **12,020 real attempt/return events** and complete before/after accessible owners are retained, together with view extents, physical addresses, actual argument words, canaries, bitmap alignment padding and sealed file/text identities.

All eight exports remain in their complete linked graphs. No stack limit, native gate, original source region or positive test was removed to obtain these results. Build, native and replay each completed on the first actual attempt for this component.

## Admission, grammar and observable state

The public HIA entry has parameter kinds `[6, 7, 1]`, effects 14 and five physical ABI words: text pointer/length, bitmap pointer/length and the full `nmaskbits` carrier. Both captured lengths are at most 4,096; the scalar narrows to unsigned low32 and must be at most 32,768 bits. The entire rounded bitmap word extent is required. The first captured NUL must exist before any store.

A metadata or absent-NUL refusal leaves all bytes unchanged. Once admitted, even an empty string clears every required complete 64-bit bitmap word. Parsing then commits regions in original order. Errors preserve initial clearing and all earlier committed regions, while the source and bitmap bytes beyond the complete required extent remain unchanged.

The native catalog covers decimal values, ranges, `N`, case-insensitive `all`, grouped offsets, every byte value at seven grammar positions, high scalar carriers, capture limits, view offsets and zero-bit error precedence. It checks that leading newline is skipped, an ordinary region followed by newline terminates, and a grouped region followed by newline can continue. A grouped suffix such as `0-7:1/2x` commits its even bits before the next parse returns `-EINVAL`. Group arithmetic retains original unsigned 32-bit wrap, including descending walks such as `64-64:1/4294967295`.

The 2,000 state-changing C errors include initial clearing; they are not all errors after a successful region. The separate 259 region-preserving error calls require a prior committed region according to the independently checked grammar and complete final bitmap. Both figures include the original-C baselines beside incorrect HIA modules. Model-derived region/group/wrap counters are labeled as such in the receipt; no native instruction trace or access-order equivalence is claimed. HIA may stop decimal scanning immediately after the uint32 limit is exceeded, whereas the original C helper can continue scanning digits before returning overflow.

Original C is executed for admitted syntax, range and overflow errors. There are 550 explicit C skips: 392 allocated bounded refusals and all 158 raw cases. Allocated skips retain real safe arguments, `called=false`, `value=null`, unchanged C roots and no C attempt/return events. Raw cases have no fabricated C record or C allocation. Their independent guard admits only an initial metadata refusal or an empty text capture, so neither NULL pointer is dereferenced and no bitmap clearing occurs.

## Physical transport and retained lifetime

Text is byte-aligned on both sides and has no artificial preceding byte. The C bitmap pointer is always aligned to eight bytes using a separate complete owner with up to seven checked padding bytes. HIA and C owners are pairwise disjoint. Verification observes every accessible byte and checks complete mapping spans, including both inaccessible guard pages in protected mode.

Protected text mappings are read-only and bitmap mappings writable. Both logical C ends happen to meet real guards in all 60 admitted protected calls; the journal records the actual geometry and does not infer that property for padded or skipped cases. Synthetic raw extents describe metadata and do not represent resident arrays of that size.

The ten retained calls reuse identical physical owners across nine transitions. Forty-six explicit caller assignments change source bytes; replay requires exact previous-after to caller-update to next-before continuity for both HIA and C. It preserves independent C state through the single refused retained operation. Reallocated owners with matching content cannot substitute for the recorded lifetime.

The seven actual incorrect modules skip initial clearing, omit uint32 group wrap, stop at a leading newline, require a grouped delimiter too early, retain the scalar high bits, return the wrong format/range error, or accept decimal `2^32`. All keep complete provider/control-flow paths and have safe witnesses. They are separate from the 33 file-only changed-observation controls.

## Original C provenance and preflights

The reference binds **32 complete original files** at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, with **107 unchanged selected regions / 20,068 bytes**, including 22 original function definitions and the ctype table. The pinned original Makefile also binds the selected aliasing and overflow compiler flags. The only exported wrapper delegates to the unchanged `bitmap_parselist` with its real signed-int prototype.

The final campaign performs two fresh byte-identical C compilations, checks both actual dependency sets, exactly one export, no undefined imports and no `DT_NEEDED` dependency. It records compiler/linker identities, controlled environment, arguments and five metadata queries: seven compiler-driver processes in the final C build. The final library has **13,696 bytes** and SHA-256:

`76049e02cfb67f55bd263c767cd0dd0d3630a834a438f8498795093e5a953e0d`

The preliminary two C compilations and their deny-all-execution file verification are retained separately and are not substituted for the final pair. Nine provenance tests passed. Thirteen independent model tests passed, including the full 256-by-seven byte classification set, a per-bit/regex oracle and two verified active hash-seed child processes.

Final harness preflight `r2` checks 37 Python sources, six actual shell syntax processes and 83 real ordinary/protected transport allocations without target execution. The earlier `r1` static/transport preflight is preserved. Between them, only the driver dependency-filter check, new workflow path lists and explanatory documentation changed; no HIA/native campaign had started.

The final workflow has exactly 123 entries in each push/PR path list: all 122 source dependencies, including itself, and the sole original-compiler capsule glob. The driver rechecks equality whenever it verifies its source closure. Broad component-directory triggers are absent, while the complete native plan remains unchanged. Existing unrelated workflows and pending CI runs were not modified or canceled.

The independent file-only reader passed on its first actual run. Its separate regex/per-bit model checked all 3,280 HIA and 2,730 C records, all 12,020 events, byte classifications, wrapped walks, signed returns, partial error state, retained lifetime and protected geometry. The reader, exact driver/command, stdout/stderr and receipt are included under `independent-observations/`; it started no processes, decoders, compilers, target libraries or target entries.

## Complete retained evidence

`raw-evidence.tar.xz` contains **1,263 regular members**, **35,715,788 uncompressed file bytes**, and is **5,091,032 bytes** compressed. SHA-256:

`42b6cb63f3d7f87afba68c46c9a6b1111fc80ac7f591ceef19b700e08ac1bb9c`

Every member was reopened and checked against its complete original bytes, mode, size and hash. The manifest records every member, original absolute roots and the special retention/checkpoint sources. The receipt records terminal scope and results. Independent and root review receipts remain outside the archive and do not change its identity.

The archive includes all eight HIA builds and wrong sources, all raw observations/events, the final C pair and dependencies, the protected child, audited replay, all 122 bound inputs and snapshots, eleven delivered source/reference/documentation/workflow files, current and historical preflights, and exact execution drivers/commands/stdout/stderr. It includes the persistent three-file source checkpoint, restored ordinary tools/restoration receipt, and the original public compiler capsule and manifest.

This is complete retained evidence. External host Python, GNU compiler/linker/decoder binaries and runtime libraries remain dependencies at their recorded identities and paths. A self-contained restoration package and fresh-location restoration have not been demonstrated.

## Reproduction and adoption

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_parselist_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parselist_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parselist_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_parselist_v1_native.py --replay NATIVE/report.json --output REPLAY
```

Use fresh output directories and the original qualified compiler paths. The dedicated workflow retains complete success or failure outputs. This receipt records the completed local campaign, not a GitHub Actions run. No guest or default-runtime adoption is claimed.
