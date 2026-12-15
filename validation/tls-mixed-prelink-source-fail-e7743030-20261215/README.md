# Mixed-prelink source CI: original e774 failure

This directory preserves the original [run 49425910567](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49425910567), [job 152138088917](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49425910567/job/152138088917), at source `e77430300014d0b97c82c5414e040a3a8e3ed90b`. The job failed on 2026-12-15 UTC. No production source, compiler, gate boundary or workflow is changed by this evidence.

## Observed outcome

The pinned original Core bootstrap completed successfully and reproduced compiler SHA-256 `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54` (673903 bytes). The first empty-PATH gate compilation then returned **2**, with empty stdout and stderr. Its input was **278939 bytes**, SHA-256 `e74da77efb67a7ce20a476cc5c35ff4b9c161837a1bda91b2460f3803c5d011d`. The outer Python command exited 1 after recording that refusal. The second gate compile, ELF link and stack proof were not reached.

Reaching `compile-0` establishes that both author commands and the preceding equality/global-shape assertions returned successfully in this pinned support source. The two original author reports and complete generated HIA have not yet been independently read from the ZIP by this evidence collector; their detailed per-function inventory remains pending. No gate, provider or guest was loaded or executed.

The original full job log is 122842 bytes, SHA-256 `c6ea62a0741f9f0407b2e26ed9b4b44596560646d8f9367d0c7ffefe58bd6a99`. The separately retained bootstrap JSON is extracted from that same log, not a new bootstrap. The exact traceback retains its original log timestamps.

## Concrete source-level follow-up

The fixed upstream compiler enforces **256 blocks per function** and **2048 SSA slots per function**, in addition to global shape bounds. The candidate author checks global functions/blocks/instructions and block-parameter count but omits those per-function limits. Reading the fixed Builder and 17 exact-record predicates gives a source-derived `allowed_record` count of 501 blocks. This is a static derivation, not execution or a measurement of the retained generated HIA. The original compiler did not print its internal first rejection reason, so that first internal reason remains unknown. Full per-function counts must be read from the original ZIP before treating the diagnosis as an observed compiler trace.

## Retained artifact identity and limits

The upload log and GitHub API agree on [artifact 16827111435](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49425910567/artifacts/16827111435): 2160692 bytes, `sha256:8da5144d4377e9bff3e969dd877ecb14dd18cccc9c5fd22030b0c95dad7a0027`, with 73 files reported by the upload action. The ZIP itself and its members were not independently downloaded/hash-verified in this evidence collection. This distinction is explicit in the JSON receipt.

The source-binding list covers the focused implementation and upstream-limit sources used for this diagnosis; it is not a claim of a complete runtime source closure. The manifest binds every retained payload in this directory. All evidence collection was read-only GitHub retrieval and text/JSON comparison, with zero repository-program, compiler, native or guest execution. Mixed-graph admission, default syscall 158, runtime qualification and full Linux acceptance remain **HOLD**.
