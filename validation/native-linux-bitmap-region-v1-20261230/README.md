# Native Linux bitmap region qualification — 2026-12-30

**The additive HIA `bitmap_find_free_region`, `bitmap_allocate_region` and `bitmap_release_region` entries passed original-tool compilation, complete linked-stack policy, actual original-Linux-C comparison, protected boundaries, retained state and separately audited saved replay.** Their complete mutable owner and real integer or void return transport are retained for each call.

This is a bounded little-endian LP64 component qualification under exclusive bitmap access. Default runtime adoption, guest integration, concurrent allocation, other word widths and full Linux replacement remain outside this result. Full Linux acceptance remains **HOLD**.

## Actual terminal results

| Check | Retained result |
| --- | --- |
| Final frozen source closure | 115 complete inputs, 1,643,197 bytes |
| Original HIA compiler processes | 24: two subject compilations and one gate compilation for each of eight modules |
| Actual native prelink gate calls | 8 |
| Complete export stack proofs | 24 pass under the unchanged 65,536-byte policy |
| Maximum export stack | 21,040 bytes; all three correct exports also require 21,040 bytes |
| HIA FFI attempts / returns | 6,306 / 6,306 |
| Correct / deliberately incorrect HIA calls | 6,299 / 7 |
| Original C FFI attempts / returns | 4,368 / 4,368 |
| Real original C returns | 2,974 signed int32 results and 1,394 void results preserved as `None` |
| Ordinary catalog | 5,068 HIA cases / 4,295 C calls |
| Retained history | 12 HIA / 12 C calls, 11 continuous transitions and two caller byte assignments |
| Protected child | 1,219 HIA / 54 C calls, exit 0 and empty stderr |
| Protected allocated / raw metadata | 100 allocated cases / 1,119 NULL-bitmap metadata cases |
| Protected C logical bitmap end at guard | Exact in all 54 actual protected C calls |
| Admitted raw empty scans | 110 HIA calls with no bitmap access and no C call |
| Aligned C projections | 3,775 actual C calls |
| Original C busy / no-space returns | 1,011 `-EBUSY` / 970 `-ENOMEM` returns |
| Specified unaligned positions | 1,393 actual C allocate/release calls whose position is not a multiple of the region span |
| Exact shorter scan prefixes | 10 actual C find calls with only the complete scanned prefix captured |
| Sealed library loads | 9 HIA loads and 2 C loads across ordinary/protected parts |
| Actual deliberately incorrect subjects detected | 7 |
| Changed saved-observation controls rejected | 31 ordinary controls and 6 raw-argument controls |
| Audited saved replay | All 6,306 HIA and 4,368 C observations pass |
| Replay execution boundary | Exactly 24 allowed full-text static decodes, zero rejected attempts, and no new target calls, library loads, compilers or guests |

The ordinary part contains 5,087 HIA calls: the 5,068-case catalog, twelve retained calls and seven incorrect witnesses. It makes 4,314 original C calls. The protected child adds 1,219 HIA and 54 C calls. All **21,348 real attempt/return events** and complete before/after accessible owners are retained, together with captured extents, physical addresses, actual argument words, canaries, bitmap alignment padding and sealed file/text identities.

| Operation | HIA calls | Original C calls | Original C return |
| --- | ---: | ---: | --- |
| Find free region | 2,119 | 1,579 | Signed int32 |
| Allocate specified region | 2,094 | 1,395 | Signed int32 |
| Release specified region | 2,093 | 1,394 | Void |

All three exports remain in each complete linked graph. No stack limit, native gate, original source region or positive test was removed to obtain these results. Build, native and replay each completed on the first actual attempt for this component. The source closure did not change after the first native build started.

## Admission and original region semantics

Each public HIA entry has parameter kinds `[7, 1, 1]`, effects 14 and four physical words: bitmap pointer, captured byte length, full argument carrier and full order carrier. The two scalar carriers independently narrow to low32. The bitmap capture is at most 4,096 bytes, the normalized argument at most 32,768, and admitted order is 0 through 31.

For a span of `2^order`, find examines aligned candidates from zero while a complete candidate fits within the requested bit count. Its admitted accessed prefix ends at `floor(bits / span) * span`, so an unscanned remainder does not require extra words. A successful find immediately marks the first available candidate and returns its position. If no candidate is free, it returns `-ENOMEM` without writing.

Specified allocation and release use the supplied position directly. That position need not be aligned to the region span. Allocation first checks the complete interval; any set bit produces `-EBUSY` without a partial write. An available interval is marked and returns zero. Release clears precisely that interval. The original release function is genuinely void; the HIA wrapper supplies its own zero status while the C observation remains `None`.

Every potentially accessed complete 64-bit word is admitted before any load or store. The end must stay within 32,768 bits, and the capture must contain all rounded words. Metadata refusals return `-EINVAL` and leave every byte unchanged. A find with fewer bits than its span has no accessed words and returns `-ENOMEM`; this includes admitted order 16 through 31 and zero-byte captures. The allocate/release interval at those larger orders exceeds the bound and is refused. Order 32 and above is refused for all operations.

The catalog covers all three operations, free and busy words, scan alignment, unaligned specified positions, word crossings, exact captured prefixes, small and maximum bounded maps, empty scans, high argument/order carriers, capture refusals and preserved bytes outside the interval. Scan-candidate totals are explicitly model-derived, not a native instruction trace or an access-order equivalence claim.

## Physical transport and retained lifetime

The HIA bitmap may be byte-aligned. The original C bitmap pointer is always aligned to eight bytes using a separate complete owner with up to seven checked padding bytes. HIA and C owners are disjoint. Verification observes every accessible byte and validates complete mapping spans, including both inaccessible guard pages in protected mode. Bitmap mappings are writable on both sides.

The C bridge passes `unsigned int` argument and signed `int` order in original order. Integer results are read as signed int32 before conversion to the HIA unsigned 64-bit carrier. Void results are never read from a return register. The final 1,981 original-C error calls are actual calls; they are not bounded-admission skips. All 281 allocated C empty-scan calls also execute the original function with a real aligned pointer.

There are 1,938 explicit C skips: 819 allocated bounded refusals and all 1,119 raw cases. Allocated skips retain safe real arguments, `called=false`, `value=null`, unchanged C roots and no C attempt/return events. Raw cases have no fabricated C observation or C allocation. Their independent admission check permits only metadata refusal or admitted empty find, and therefore never allows a NULL bitmap to be probed, set or cleared. The 110 admitted NULL empty scans return `-ENOMEM`. Synthetic raw extents represent metadata, not resident arrays of those sizes.

Twelve retained calls reuse identical physical owners across eleven transitions. They allocate, attempt a busy allocation, release, allocate again, exercise an unaligned position, find with high scalar carriers and finish with an empty scan. Two explicit caller assignments update bitmap bytes. Replay requires exact previous-after to caller-update to next-before continuity on both independently retained HIA and C sides; replacing an owner with matching contents cannot substitute for its observed lifetime.

The seven actual incorrect modules omit find's allocation, ignore scan alignment, ignore busy allocation, clear from zero, retain high argument bits, retain high order bits or return `-EBUSY` in place of `-ENOMEM`. Each preserves complete provider/control-flow paths and has a safe distinguishing witness. They are separate from the 37 saved-observation controls. Three of those controls actually change the retained FFI event's export, void return or full-width argument and require rejection by the event verifier.

## Original C provenance and preflights

The reference binds **26 complete original files** at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, with **70 unchanged selected regions / 16,078 bytes**, including thirteen original function definitions. The pinned Makefile binds the selected aliasing and overflow compiler flags. Three thin wrappers delegate to the unchanged inline bitmap-region functions and their original find/set/clear dependencies, retaining real signed-int and void prototypes.

The final campaign performs two fresh byte-identical C compilations, checks both actual dependency sets, exactly three exports, no undefined imports and no `DT_NEEDED` dependency. It records compiler/linker identities, controlled environment, arguments and five metadata queries: seven compiler-driver processes in the final C build. The final library has **13,672 bytes** and SHA-256:

`d86f8c8dfdcc62bf7a786da692c3af4cce51120ab3599eab07fa759f49d9db90`

The preliminary two C compilations and their deny-all-execution saved file verification are retained separately and are not substituted for the final pair. Nine provenance tests passed. Twelve independent model tests passed, including a per-bit reference model and two verified active hash-seed child processes. The final harness preflight checks 37 Python sources, six actual shell syntax processes and 65 real ordinary/protected transport probes without invoking HIA or original C targets.

The workflow has exactly 116 entries in each push/PR path list: all 115 source dependencies, including itself, and the sole original-compiler capsule glob. The driver rechecks equality whenever it verifies its source closure. Broad component-directory triggers are absent, and the complete native plan is retained. Unrelated workflows and pending CI runs were not changed or canceled.

The independent file-only reader and its exact driver, command, stdout/stderr and result are retained under `independent-observations/`. Its independent per-bit model checks actual integer and void observations, free-region selection, complete state, retained lifetime, physical geometry and saved decoder bindings without executing a target, loading a target library or starting a compiler/decoder process. The final independent member/live-file review is retained beside the archive.

## Complete retained evidence

`raw-evidence.tar.xz` contains **1,068 regular members**, **34,729,383 uncompressed file bytes**, and is **5,016,196 bytes** compressed. SHA-256:

`42baf1c10f8a15bc7a6fecdd358b2871fdc5befdf70b3cab3efa725587c94cab`

Every member was reopened and checked against its complete original bytes, mode, size and hash. The manifest records every member, original absolute roots and the special retention/checkpoint sources. The receipt records terminal scope and results. Independent and root review receipts remain outside the archive and do not change its identity.

The archive includes all eight HIA builds and wrong sources, all raw observations/events, the final C pair and dependencies, the protected child, audited replay, all 115 bound inputs and snapshots, eleven delivered source/reference/documentation/workflow files, current preflights and exact execution drivers/commands/stdout/stderr. It includes the persistent three-file source checkpoint, restored ordinary tools/restoration receipt, and the original public compiler capsule and manifest.

This is complete retained evidence. External host Python, GNU compiler/linker/decoder binaries and runtime libraries remain dependencies at their recorded identities and paths. A self-contained restoration package and fresh-location restoration have not been demonstrated.

## Reproduction and adoption

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_region_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_region_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_region_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_region_v1_native.py --replay NATIVE/report.json --output REPLAY
```

Use fresh output directories and the original qualified compiler paths. The dedicated workflow retains complete success or failure outputs. This receipt records the completed local campaign, not a GitHub Actions run. No guest or default-runtime adoption is claimed.
