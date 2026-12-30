# Qualified HIA bitmap interval weight — 2026-12-30

The fresh r2 campaign passes **25,612 actual HIA calls and 24,991 actual original Linux C calls**, followed by audited saved replay and complete archive byte/mode readback. The independent reader checks all **101,206 actual FFI event records** and the full state of every allocation.

`native_linux_bitmap_weight_from64_v1` implements the selected bounded LE64 `bitmap_weight_from` contract. A nonempty interval returns its set-bit count. An empty interval returns the normalized unsigned `end`, including `UINT32_MAX`. The HIA source has one function, one export and seven blocks. Its parameter codes are `[6,1,1]`, with `read,trap` effects. Both endpoints independently narrow to low32; a 4,096-byte capture cap precedes the no-access empty path. A nonempty interval requires `end <= 32768` and the complete terminal LE64 word. All readonly owner bytes remain unchanged.

## Actual qualification

| Item | Retained result |
| --- | ---: |
| Frozen final source closure | 130 files / 1,385,613 bytes |
| Final original compiler processes / prelink gates | 21 / 7 |
| Complete correct export stack | 8,800 / 65,536 bytes |
| Maximum across all seven export proofs | 8,992 / 65,536 bytes |
| Ordinary catalog | 25,264 calls |
| Actual HIA calls / completed returns | 25,612 / 25,612 |
| Correct-module / incorrect-module HIA calls | 25,606 / 6 |
| Actual original C calls / completed returns | 24,991 / 24,991 |
| Original C empty / nonempty interval calls | 12,891 / 12,100 |
| Retained owner calls / transitions | 10 / 9 |
| Caller byte assignments between retained calls, per side | 9 |
| Protected HIA calls | 332: 84 allocated plus 248 raw null metadata cases |
| Protected original C calls | 57 |
| Exact C logical ends at inaccessible pages | 43 |
| C protected empty cases with separately recorded alignment padding | 14 |
| Actual aligned C projection calls | 21,821 |
| HIA calls with unaligned bitmap addresses | 22,152 |
| Allocated domain refusals with explicit C skips | 373 |
| Raw null no-access successes / refusals | 78 / 170 |
| Rejected changed-observation controls | 23: 19 ordinary plus four raw |
| Audited original static decoder processes | 21: seven libraries times three decodes |
| New target calls, loads, compilation or guests during replay | 0 |

The totals include the six explicitly labeled wrong-module witnesses and their real original C comparisons. Every C return is the actual unsigned-long64 value; skipped comparisons retain an absent return. The 20,736 all-byte cases exhaust all 256 byte values at 81 endpoint pairs. Other cases cover word boundaries, single-bit positions, every byte view offset, complete-word refusals, oversized captures, full-width carriers, maximum bitmaps, large empty results and continued owner state.

The six wrong modules have distinct safe witnesses: returning zero for empty intervals, ignoring the start, counting word padding, retaining the raw start, retaining the raw end, and reducing a nonempty weight to a Boolean. Full loaded text and sealed library identities are checked around every invocation. Protected HIA roots end at inaccessible pages. The separate C projection retains its seven alignment bytes and records whether the logical end itself reaches the guard.

## Original Linux reference

The reference binds Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`: 41 complete original files and 34 exact regions, totaling 8,490 selected bytes and including eight complete definitions containing 2,385 bytes. `bitmap_weight_from`, `bitmap_weight`, `__bitmap_weight`, generic software hweights, `GENMASK` and `unlikely` dependencies remain byte exact. The sole exported wrapper only forwards the aligned bitmap and two unsigned endpoints.

The qualified campaign performed two fresh identical C compilations. A separate preliminary pair is also retained. The final library is 13,544 bytes, SHA-256 `c7910ad9903657056eaf71402b8caf1afe7dfddfe76872f26ffb1df0160e45cf`, with the sole expected `oracle_bitmap_weight_from` export, no undefined symbols or dynamic library dependencies, and exact recorded dependencies. HIA accepts checked unaligned byte captures; real C calls meet the original eight-byte word alignment while preserving complete logical owner bytes.

## Retained failed build

The first build completed the correct module and five controls: 18 successful compiler processes and six original prelink gates. The final `returns-boolean` control's first subject compilation exited 2 with empty diagnostics. That control used a Boolean-to-u64 cast. Only its spelling changed to explicit reachable zero/one branches; the correct HIA, ABI, model predictions, C reference and native driver stayed byte-identical.

A fresh r2 directory rebuilt every module and passed. The first build's old source snapshot, 13 attempted subject-compiler captures, six gate-compiler captures, outer process record and full error output remain in the archive. Both rounds account for **40 actual compiler attempts and 13 successful gate calls**. The failed round executed no HIA or C target calls and does not qualify the component.

Preparation records include nine model tests, eight C provenance tests, 37 Python syntax checks, six workflow shell checks and 184 actual allocation/geometry checks. The model suite passed again after the control correction. Its retained final tool-output chunk records completion and is labeled as a continuation chunk, rather than a reconstructed full transcript. Both independent preflights retain their original source snapshots. Preparation and successful target execution are recorded separately.

## Replay and complete retention

The saved verifier reconstructs the exact case sequence, checks original full-width HIA arguments and explicit C narrowing, verifies every owner/canary byte and actual event pair, and re-establishes each retained `after → caller update → before` transition. Changed-observation controls cover returns, large empty results, source bytes, alignment padding, raw pointers and lengths, endpoint conversion, skipped calls, cross-side overlap, sealed text and retained state.

The audit admits exactly 21 original static decoder processes. It reports no rejected runtime attempts and a completed inactive scope. It performs no new HIA/C calls, library loads, compilation or guests. Real commands, process-group cleanup, standard streams, both C compilation pairs, all object/link/gate/stack products, original compiler capsule, bound sources and complete native/replay records are retained.

The sole archive contains **1,277 regular members / 46,049,248 logical bytes**. It is **5,442,004 bytes**, SHA-256 `f56f5fc2fa34155a2c16dce82d488b7bdb6f359af0eabbcda331458f8ffdd792`. Every member was reread against the original file for bytes, SHA-256 and mode. The independent reader also verifies all 1,277 corresponding original files, all 25,612 HIA and 24,991 C observations, all 101,206 FFI events, complete readonly state, six wrong modules, continued allocations and static decoder bindings. It invokes no new subprocess, decoder, compiler, library load or target.

The [receipt](receipt.json) records aggregate identities and counts; [manifest](manifest.json) maps original absolute roots to archive members; [independent readback](independent-readback.json) records the separate full-state check. Its source and result sit outside the immutable sole archive. The root archive review records final delivery identities separately.

## Remaining integration

This batch qualifies its bounded synchronous LE64 component. Default-runtime adoption, 32-bit `unsigned long`, concurrency, access-order equivalence and whole-Linux acceptance remain separate work. No guest ran in this campaign, and root `Makefile` selection is unchanged. The workflow performs the original-tool build, full campaign and audited replay with retained failure output; publication does not establish a hosted CI pass. Original absolute paths remain in build reports. Fresh-location portable restoration was not exercised.
