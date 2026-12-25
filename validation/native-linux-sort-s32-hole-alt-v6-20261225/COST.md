# Hole alternate v6 performance: reject as promotion

Both actual observations use the unchanged 908-row original caller, candidate verified by the exact semantic receipt, existing qualified stack alternate, old HIA, and the original C O0/O2/UBSan reference. Each includes 58,112 timed checked calls; all expected output/tail/canaries and negative/refusal controls pass, and each artifact is byte-identical across independent builds. Timings include per-call clock overhead, not input cloning or output checking.

Paired whole-sweep median candidate/reference ratios (lower is better):

| comparison | A | B |
| --- | ---: | ---: |
| Hole / existing low-stack alternate | 1.390 (1.250–1.637) | 1.380 (1.243–1.677) |
| Hole / old HIA | 0.770 (0.726–0.824) | 0.697 (0.640–0.811) |
| Hole / original C O2 | 13.744 (12.287–16.586) | 13.531 (12.364–14.254) |
| Existing low-stack alternate / original C O2 | 10.723 | 10.340 |

The new structure passes bounded semantic and strict engineering stack gates but loses to the existing low-stack alternate in all eight paired measurements. It remains a non-selected candidate; do not substitute it or lower the performance criterion. The existing alternate remains the faster observed HIA candidate and original C performance remains open. The five earlier strict stack failures are unchanged and retained by the replay pipeline. Local ordinary numerical caller only; no kernel performance or production inference.

Exact reports A `872c71fb67ffdb4cd715300d2a5bdafc638525415878647638cb85c1d837352b`, B `4e6f945920db1ce81a3c419e8603cfe0443778d214689c21969f083e901261a6`.
