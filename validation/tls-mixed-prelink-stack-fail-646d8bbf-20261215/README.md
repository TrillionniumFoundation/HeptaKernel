# Mixed-prelink source CI: original 646 stack failure

This directory preserves [run 49427734743](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49427734743), [job 152144447924](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49427734743/job/152144447924), at source `646d8bbfae7a0e175b73e4ef15ea305b5559a248`. The original job ran from 2026-12-15 00:17:58 to 00:19:00 UTC and failed. This evidence changes no production source, compiler, gate or workflow.

## Observed failure

The original Core bootstrap succeeded and reproduced the unchanged 673903-byte compiler, SHA256 `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`. Step 8 then failed in `native_stack` at support line 110:

```python
assert required <= 65536
```

The original formula is `3 * (8 + C) + 4096`. Neither C nor the required total was printed before the assertion. Their exact values and the deepest static call chain remain unobserved in this evidence and must be obtained from the retained original artifact. No proposed source-level reduction is recorded here as a measured fix.

Reaching this assertion establishes, through the pinned source's complete control flow, that both author commands, source equality and shape checks, both empty-PATH compile commands, object equality, ELF/export/no-relocation checks, undefined-symbol check, canonical full-text decoder and Analyzer, positive return-site check and no-handoff check completed first. This is explicit source-backed inference, not a claim that their individual original command files have already been downloaded. The original ZIP's HIA, object bytes and detailed author receipts still await independent artifact readback. The shared gate link and final successful compiled receipt were not reached.

No gate, privileged provider or guest was loaded or executed. Passing the earlier compile stages gives no mixed-graph or runtime qualification.

## Original bytes retained

The complete API job log is 122407 bytes, SHA256 `799329f63b1a6c26f8cd7b7544aaad464d667999581cecdf624ccb9b1a0109dd`. The bootstrap JSON and exact timestamped traceback are extracted from that log, not from a new execution. The directory also retains original run/job/artifact/source API responses, focused source identities, the failure receipt and the explicit progress-versus-pending distinction.

The upload log and API agree on [artifact 16827163280](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49427734743/artifacts/16827163280), 2321590 bytes, SHA256 `b3148cbf7e28832960ca7855e4c4491139bbd9c1c26b08438306e17d4e828f4e`. The upload action reported 80 files. This evidence collector has not independently downloaded or hashed the ZIP and its members. The JSON records that limitation.

The preceding e774 first-compile refusal remains a separate historical failure. This later failure demonstrates progress to the unchanged stack assertion and does not replace the earlier original evidence. A fixed-artifact read-only diagnostic has been authored separately to read the complete original data without recompiling or loading it; its execution result is not claimed here.

All collection used read-only GitHub API and text/JSON comparison. There were zero new repository-program, compiler, native-subject or guest executions and no ref changes. The 65536-byte stack and 3-times-plus-4096 policy remain unchanged. Mixed-graph admission, default syscall 158, runtime qualification and full Linux acceptance remain HOLD.
