# Hweight ordinary adapter: historical R2 source controls

This directory preserves the original R2 preparation and adapter-control run. Both completed successfully. The source stage ran 16 controls with 0 failures and 0 errors. A subsequent independent static review found an additional observer type check to add; that finding is preserved here and will be addressed in a separate R3 candidate.

## Actual runs

| Stage | Original job | Exit | Complete outer stdout / stderr |
| --- | --- | --- | --- |
| PREP R2 | `1a2a654c4b6-d253-182be` | 0 | 349 / 0 bytes |
| SOURCE16 R2 | `1a2a6591d3f-d253-18340` | 0 | 340 / 0 bytes |

SOURCE16's complete inner logs contain 42 stdout bytes and 3,219 stderr bytes, including all 16 unique successful method outcomes. Both process-record files retain the root's original issued request and start response, authoritative terminal response, complete EOF streams, and all 13 original durable files. Every durable file has its original bytes and before/after version, SHA-256 and mode evidence. PREP's 577,529-byte stdin is retained completely, including all nine original binary-read pages.

The preparation and source reports bind 44 source files. All before/after identities match. The source stage measured 44 functional source paths and 4 loaded project modules. The original published HIA source16 and typed interpreter were not rerun. Compiler, decoder, gate, subject load/call, and guest counts are all zero.

## Observed data and raw retention

| Original stream | Rows | Bytes | Retention |
| --- | ---: | ---: | --- |
| observations.jsonl | 79,700 | 12,399,698 | Original host file retained; full archival pending |
| goldens.jsonl | 96 | 11,092 | Complete original bytes published |
| refusals.jsonl | 84 | 9,067 | Complete original bytes published |
| domain.jsonl | 608 | 74,836 | Complete original bytes published |

The three smaller streams have complete Git create and full-readback evidence. Their original JSONL text is unchanged; full-width integers were never parsed and rewritten. The large corpus file's SHA-256 is `b68f836da4a021cdf4a02f7a31f4dea0afc530d8617ca6f3e386baaa04cb523d`. Its producer-computed Git identity is `be4ffca9b746e70d97c07e343f705dc33b12ab92`; the collector has not created that blob or read its entire contents. Its exact original path, version, mode and fresh file-info response remain in the source process records and summary.

The corpus preserves all 79,700 source rows: hweight8 has 3,733, hweight16 has 69,013, and hweight32 and hweight64 each have 3,477. These are scalar cases with alignment 0 and no output allocation. The four ordinary records use one raw-u64 argument, result code 1, effects 8, and 1,312 bytes of metadata. No machine invocation is credited by these synthetic controls.

## Later static finding

R2 correctly rejects bool and float values in encoded scalar arguments. The domain log contains the eight bool-argument and eight float-argument refusals added for this requirement.

The later peer `d9eb0d203c7be31fb50c94c8e6bcebb33ff9454d` found a separate gap: for a scalar observation, replacing the empty `roots` list with an empty dictionary or empty string passes the existing empty iteration. R2 does not check that this field is exactly a list. This finding was established by source inspection without executing a new case. The original 16 successful outcomes remain the actual historical result; they do not cover these two missing container witnesses.

Root has requested a separate narrow R3 adding an exact-list gate and explicit refusals. No R2 source or original job has been rewritten, and no R3 stage has been launched.

## Source and ancestry

The 12 new R2 source artifacts are preserved under `frozen-new-source/`. They are historical snapshots, not replacements of live shared source paths. The complete 44-file source bundle also retains all 32 original published inputs.

The private runner `9ae1bb3b00fd6dca8fd0b36ff9887f2cb8a460c5` derives from the historical parent `3a92f4112a2ae725ddbc33672702a2ad612f4efb`. The current shared native runner is `5b3cfed0879095ee570e2cafd629322562af6d92`. The historical parent is not treated as that current shared preimage. Thirty-six native functions and GuardedRoot remain byte-identical; validate_observation has an explicit R2 argument-validation insertion.

R1 was rejected during review and never executed. Its packet and complete R1-to-R2 inverse remain linked from the core review packet. The original complete prepare/auditor inverses, exact requests, payload, root releases and create/readback records are preserved alongside the actual reports.

## Collector notes

Two collector-only assumptions were corrected and retained in the process records: request_fingerprint is the exact SHA-256 digest string, and inner stdout/stderr files have measured mode 0600. Their original bytes, hashes and versions were unchanged. These corrections did not rerun or modify either producer.

This history package changes no shared source, compiler, profile, loader, stack limit, main ref or workflow. The full large observation archive and the separate R3 review remain outstanding.
