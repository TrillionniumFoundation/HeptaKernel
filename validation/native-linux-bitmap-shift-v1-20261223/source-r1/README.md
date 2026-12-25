# Linux bitmap shift: actual bounded SOURCE20 qualification

The PREP and SOURCE20 stages completed successfully for the frozen 52-file tuple. The source suite ran all 20 original methods with zero errors and zero failures. This package records that source-model and typed-interpreter result. Ordinary native compilation and execution have not been established by this package.

## Exact leaf boundary

The component exports generic left and right bitmap shifts for explicit 32-bit and 64-bit Linux word-value profiles. It uses one captured read-only source root and one independent mutable destination root, each bounded to 4,096 bytes. Both raw scalar carriers, `shift` and `nbits`, follow Linux unsigned-int low-32-bit normalization.

Captured-buffer caps are checked before the zero-count return. A zero normalized count does not access either buffer. For nonzero counts, both full rounded-word extents are checked before memory access. The additional captured safe domain requires `floor(low32(shift) / W) <= ceil(low32(nbits) / W)`. Equality clears the destination extent; larger offsets are refused before access. Refusals preserve the complete captured roots.

Generic left shifts retain storage padding across the complete rounded-word destination. The small-constant inline-left variant has a different tail-masking rule and is not covered by an equivalence claim. Generic right shifts mask the logical source tail before shifting. These distinctions are explicit in the frozen source, independent oracle, literals and controls.

## Actual results

The same 52 paths and all four file-identity fields matched the frozen bundle, preparation snapshots, execution snapshots and inner-suite snapshots. Their source byte total is 1,027,832. Five project modules were loaded. The full original stderr contains exactly one successful outcome for each of the 20 original methods.

| Original stream | Rows | Bytes | Collection |
| --- | ---: | ---: | --- |
| Corpus | 6,752 | 49,854,476 | Original full-file metadata; body pending |
| Goldens | 1,024 | 2,265,264 | Original full-file metadata; body pending |
| Properties | 10,456 | 31,318,066 | Original full-file metadata; body pending |
| Numeric mutants | 96 | 229,543 | Complete original JSONL and full Git GET |
| Parser refusals | 48 | 1,180,968 | Complete original JSONL and full Git GET |
| Observer, pin and other refusals | 256 | 319,056 | Complete original JSONL and full Git GET |

The original interpreter recorded 149 parses, 18,348 calls, 18,336 returns, 6,241,230 instructions, 693,358 blocks, 428,239 loads and 519,462 stores, with zero internal calls. Twelve controlled calls did not return: four instruction-fuel, four block-fuel and four checked-shift cases. Eight strict-observer baseline calls returned without being inserted into the six original lists. Python preflight and observer or pin refusals do not become interpreter calls. The counters have not been filled or adjusted.

The 128 independent literal facts were checked at all eight declared offsets. The four corpus groups each contain 1,688 rows. The original per-call budgets remain 65,536 instructions and 8,192 blocks.

## Original evidence and review boundary

There are 39 complete original records totaling 3,027,136 bytes across 78 original read pages. They include both complete original root-issued envelopes, 13 PREP durables, 12 SOURCE durables, full outer and inner reports, both inner logs and the three complete smaller streams. SOURCE omitted stdin in its exact request, so no nonexistent stdin record is claimed.

The collector completed 48 process checks and 149 original-data checks. These are collector checks and do not stand in for root's independent review. The collector did not start, retry, cancel or rerun either producer and did not modify main.

Complete private original capsules use mode 0600, fixed-version reads, full SHA256/Git-byte identities and single-link checks. The parser page-response capsule is stored as two contiguous parts; its complete logical identity is bound to their ordered concatenation. Public operational reports are labelled projections, not original byte identities. Their whole positional inverse proofs are retained privately. All 2,782 retained numeric tokens and three quoted request-number tokens are preserved exactly.

Of 85,167,373 original JSONL bytes, 1,729,567 are completely captured and published here. The remaining 83,437,806 bytes have fresh exact metadata matching both actual reports and remain pending lossless archival. No new compression job was started.

## Publication and reuse

The proposed source change is 51 new frozen paths plus one retained toolchain-lock path. The publication preimages were checked against checkpoint 192, commit `171a0919a20ed4047205d756ef710e3b44e1e0f4`. The exact executed source bytes are preserved; unrelated main changes must remain intact.

The original frozen core and outer packets are retained under `recipe/` as historical preparation context. Their former unexecuted labels remain unchanged. Actual qualification is stated only in this package's completed reports and summary.

This bounded leaf is a step toward the broader kernel implementation. It does not establish unrestricted bitmap behavior, native-machine qualification, default-runtime behavior or whole-kernel readiness.
