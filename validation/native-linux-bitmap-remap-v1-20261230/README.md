# Native Linux bitmap remap: retained r2 qualification

Date: 2026-12-30. Host generation: `recovered-local-2026-12-30-generation-2`.

**The captured six-word HIA `bitmap_remap` component passed the original-tool build, 9,080 actual HIA calls, 6,122 actual original-C calls, and separately audited saved replay.** This is a bounded component qualification. Default runtime adoption, guest integration, concurrent atomic equivalence, and full Linux acceptance remain **HOLD**.

The successful r2 closure contains 137 files totaling 2,196,321 bytes. Their bytes and modes stayed fixed throughout build, native execution, and replay. The historical r1 attempt is retained: one original compiler invocation against a nine-word public ABI exited 2, with empty stdout/stderr and no completed module, target load/call, or guest execution. The original tool permits at most six public register words. The r2 capture representation complies with that existing limit; the compiler and gate are unchanged.

## Actual results

| Stage | Completed observations |
|---|---:|
| Correct plus deliberately incorrect HIA modules | 8 |
| r2 compiler attempts / completed compiler processes | 24 / 24 |
| Original native prelink gate calls | 8 |
| Complete export stack proofs | 8 |
| Correct export stack | 62,752 bytes |
| Maximum stack across all modules | 62,944 bytes |
| Unchanged stack policy | 65,536 bytes |
| HIA attempts / returns | 9,080 / 9,080 |
| Correct / deliberately incorrect HIA calls | 9,073 / 7 |
| Original-C attempts / actual void returns | 6,122 / 6,122 |
| FFI attempt and return events | 30,404 |
| Ordinary process HIA / C | 6,516 / 6,099 |
| Protected child HIA / C | 2,564 / 23 |
| Retained calls / transitions / caller byte assignments | 12 / 11 / 7 |
| Ordinary / raw changed-observation controls | 34 / 8 |
| Audited replay static decoder subprocesses | 24 |
| Replay rejected attempts | 0 |
| New replay compiler / load / target / guest calls | 0 / 0 / 0 / 0 |

The r2 compiler-attempt journal records each `subprocess.Popen` audit event for either original qualified compiler, with variant and complete argv. This accounting is distinct from completed modules. Including the one failed r1 invocation, the retained history contains 25 original HIA compiler attempts. The old report's zero completed-process aggregate remains unchanged and does not erase its failed attempt.

The campaign compiled the locked original C reference twice in a fresh campaign directory, with seven GCC driver processes including tool metadata queries. Both complete ELF files are identical. A separate preliminary pair and its file-only verification are retained as preflight, not substituted for the campaign build.

## Captured interface and original semantics

`native_linux_bitmap_remap64_v1` has logical parameters `[mutbuf, readbuf, u64, u64]`, encoded as `[7, 6, 1, 1]`, effects `14`. Its six physical words are destination pointer/extent, readonly pool pointer/extent, the entire raw `nbits` carrier, and the entire packed-offset carrier.

Source, old-map, and new-map offsets occupy packed bits 0–15, 16–31, and 32–47. The high 16 bits must be zero. Destination capture is bounded at 4,096 bytes, pool capture at 12,288 bytes, and unsigned low32 `nbits` at 32,768. Every logical bitmap requires `8 * ceil(nbits / 64)` bytes. Before any access the wrapper checks both caps, reserved bits, normalized count, destination extent, and all three offsets and remaining pool extents. Zero bits still require all metadata checks, then return success without deriving or borrowing bitmap pointers.

For nonzero admitted calls, three exact readonly slices share one pool. They are borrowed, passed to the private engine, and ended within the same block. The exclusive destination has a separate owner. Root's retained source comparison confirms the former coordinator only changes its function name and the following nine complete providers are byte-identical to r1. The private engine's internal ABI is not a public nine-word FFI entry.

The engine clears complete destination words and scans only logical source bits. Selected bits map through their ordinal in the old map to an ordinal modulo the new map's weight. Bits outside the old map, or calls with an empty new map, retain identity positions. Collisions set the same destination bit. The whole readonly pool and destination bytes after the complete-word extent remain unchanged. Every metadata refusal preserves all owner bytes and returns unsigned `-EINVAL`; success returns zero.

## Original Linux reference

The dedicated lock binds Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, 41 complete original files, 110 exact selected regions totaling 22,798 bytes, and 30 unchanged function definitions. The reference closure contains 94 inputs. It retains original remapping/rank/search/hweight/zero helpers, instrumented `set_bit`, and x86 `arch_set_bit` under the explicit `CONFIG_SMP=1` GNU LE64 profile. Original bodies are not replaced by Python or handwritten C approximations.

The wrapper is actual `void oracle_bitmap_remap(unsigned long *dst, const unsigned long *src, const unsigned long *old, const unsigned long *new, unsigned int nbits)`. Its return remains Python `None`. HIA status and the C void result are checked independently before comparing complete byte state. The original atomic instruction does not establish concurrent equivalence for the exclusive-access HIA implementation.

The campaign library is 13,664 bytes, SHA-256 `1aad1a3b712bbf0173df0099b7c3c57a42265ad53cc0e30048f4ef74272de972`. Both compilations have exact expected dependencies, only the declared export, no unresolved imports, and no `DT_NEEDED`. Commands, controlled environments, tool identities, complete source snapshots, and ELF checks are retained.

## Physical owners, aliasing, and boundaries

Each allocated HIA case and C projection has two complete physical owners: destination and readonly pool. Both owners and the two sides' allocations must be disjoint, including inaccessible guard spans. Checks include all mapping bytes, alignment padding, and canaries. Actual C readonly pointer differences must match the three packed offset differences; the views are never split into separate copied arrays. The HIA record contains its actual public pool pointer and packed carrier, without fabricated private-pointer observations.

One whole-owner C projection aligns all three readonly views only when their offsets share a phase modulo eight. Incompatible phases explicitly skip C with `argv=None`, `value=None`, and no FFI events; their allocated C owners remain observed before/after. The campaign contains 6,099 aligned C projections, 35 admitted HIA calls with incompatible-phase C skips, and 437 allocated metadata refusals. All 2,486 raw-null cases skip C. Of those raw cases, 112 admit zero bits after every metadata check and 2,374 refuse without access. Huge declared extents are metadata carriers, not claimed resident arrays.

Actual pool overlap includes 78 exact readonly aliases on each side and 31 HIA / 17 C partial aliases. These overlap broader classifications and are not additive categories. Wrong-module witnesses remain separately labeled.

Protected pools are mapped readonly; destinations are writable. The required C destination end is exactly at a guard in all 23 C calls. Source/old/new ends reach guards in 12/12/23 respectively, so 12 calls have all four required ends at guards simultaneously. Other logical ends are valid interior pool boundaries and are not described as guarded ends.

## Catalog and retained lifetime

The executed plan is 6,497 ordinary cases, 78 allocated protected cases, 2,486 raw cases, 12 retained calls, and seven compiled wrong witnesses. It includes all 4,096 combinations of three four-bit maps, 1,280 byte-source cases, complete-word/capture boundaries, zero and maximum counts, high carrier bits, reserved packed bits, offset limits, exact/partial readonly overlap, and alignment phases.

The retained sequence preserves actual addresses and each side's own complete byte state. At index 6 a 128-bit operation with offsets `(0, 33, 64)` writes HIA but skips C for phase incompatibility. Later calls overwrite only the first destination word. Different second-word/tail bytes survive independently through the final zero-bit call. Every previous-after → explicit caller assignments → next-before transition is checked on both complete owners, including all seven assignments to pool bytes or destination bytes.

The independent model suite passed 13 tests including two actual hash-seed subprocesses. The final transport preflight checked 142 real allocation arrangements, 38 Python ASTs, six shell blocks, exact CI paths, and rejection of the old nine-word public ABI. Its compiler-attempt observer was exercised using one explicitly labeled Python stand-in child, not a HIA compiler. These tests and probes add no native target calls.

## Incorrect subjects and saved controls

Seven actual changed modules are built, gated, loaded, and executed: `skips-initial-zero`, `identity-instead-of-remap`, `swaps-old-new`, `shifts-source-position`, `raw-nbits`, `scans-padding`, and `returns-one`. Every safe witness has an actual status or state distinguishing it from the correct contract. The original C reference remains unchanged and supplies the correct comparison where eligible.

The separate 42 saved-observation controls alter returns, destination/source/old/new bytes, unused pool bytes, tails/padding, actual pointers and packed carriers, normalized C count, skipped-call markers, text identity, physical overlap, retained continuity, raw metadata, or FFI export/return/argument events. Every changed record is rejected by saved verification. These are observation-corruption controls, not additional native wrong-subject calls.

## Audited replay and independent readback

The replay rechecks complete build proofs, shared build/reference identities, campaign-local paths, C provenance, every backing state and FFI event, retained transitions, and controls. The unchanged audit permits only the specific trusted static decoder invocation over complete immutable HIA `.text`. Eight modules checked three times produce exactly 24 decoder subprocesses. Its scope completes with zero rejections and becomes inactive afterward; no compiler, library load, target entry, alternate execution path, or guest is admitted. First-line load and entry guards remain in place.

The independent reader separately reconstructs remapping through a bit-set/ordinal model, compares every native and original-C record, checks the full four-bit/byte domains and actual owner geometry, and confirms all retained HIA/C state divergence. It also validates the compiler-attempt journal, replay decoder receipts, and retained r1 failure/snapshots. It invokes no subprocess, decoder, compiler, library, target, or guest. Its initial full-record readback passes at the retained `independent-observations/` path; the final reader and receipt outside this archive additionally bind the completed archive's members.

## Complete retention and historical failures

`raw-evidence.tar.xz` contains **1,590 regular members**, **57,914,901 logical bytes**, and **7,831,592 compressed bytes**. SHA-256: `d2ee0b5d068f5070e0993808579dd6415f3dd845931f1a4a69b2ab3ffb0da207`.

The manifest lists every size, hash, and exact permission mode. Packing rereads every member, rejects duplicate names, links, sparse/special files, and compares all bytes/modes to live originals. The receipt binds terminal reports, counts, stack proofs, outer processes, and original-C inventory. The external independent reader/receipt bind the finished archive without rewriting it.

Retained content includes the complete successful r2 build/native/replay, observations and events, protected child captures/receipt, all 137 frozen inputs, all 16 delivery sources, independent record readback, both generations of preflight/source checkpoints, preliminary and campaign C pairs, and original tool restoration. It also preserves r1's failed compiler attempt and all frozen snapshots, the static ABI diagnosis, root source-delta check, complete source-fetch attempts, source-creation scripts and output, and mode-verified recovery checkpoints.

Two preparation errors are kept distinct from target execution: the first reference source-creation script lacked a parent-lock index; the first file-verification receipt driver printed a nonexistent field after successful verification. Their failed outputs and corrected successors are retained. No successful r2 target evidence is inferred from those preparations or the failed r1 compile.

The tool package includes all 455 restored original members and the public capsule `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/raw-evidence.tar.xz`, SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. Verification still binds absolute original tool/runtime paths, host Python/GNU tools, and runtime identities. This is complete retained evidence, **not a demonstrated self-contained fresh-location restoration package**. No fresh-location restoration or new target execution is implied by archive readback.

## Reproduction and CI scope

The `execution/` members retain exact commands and terminal output for `tests/test_linux_bitmap_remap_v1_native.py --build`, `--run` against that exact build report, and `--replay` against that exact native report, using fresh directories and the original compilers under `/tmp/heptakernel-0095-ordinary-tools/qualified-tools/`. The recorded environment and tool identities are part of the evidence boundary.

Both workflow event filters contain exactly the sorted 137 dependency paths plus one original compiler-capsule glob, 138 entries each. There are no broad `src/**`, `tests/**`, or `tools/**` triggers. Every declared source dependency triggers the campaign; unrelated coverage/README/component changes do not. The dedicated workflow retains complete success and failure artifacts. Root Makefiles and unrelated ongoing components remain outside the frozen source closure.

This batch does not promote a default route, guest boot, full Linux completion claim, or any previously stopped workstream.
