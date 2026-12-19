# Three caller prefixes: actual flag-origin data result

The new checker completed its first and only invocation in original terminal `0dc835`, exit 0. Complete stdout is 1,143 bytes and complete stderr is empty. The complete result is 1,501,759 bytes:

- Git blob: `82e3a0ca07dc4e7b2d60d7d01357763ab391f3d6`
- SHA256: `a1d40408ef5f2a2dd11b708c5c999464ee3c68e84832fd872fcd990e43cdc8a6`
- Status: `ALL_REACHABLE_CF_ZF_READS_MUST_DEFINED`

The method remained the frozen 37,224-byte source `41b7c655912c0cc88f907cf143a74074ddc0520b`. Its sole external input remained the complete decoder report `9539d9afa5e2c395fa8d4f2f7863892bdcb3f520`. The full source was reviewed by ROOT before the first invocation. The immutable files under `source/` preserve their preparation-time state; their “not invoked” descriptions are historical and were not rewritten after this result.

## Observed data result

| Prefix | Instructions | Consumer sites | CF/ZF read pairs | Unknown/undefined consumer origins |
|---|---:|---:|---:|---:|
| f12 | 274 | 17 | 19 | 0 |
| f10 | 309 | 14 | 15 | 0 |
| f31 | 177 | 12 | 12 | 0 |
| Total | 760 | 43 | 46 | 0 |

All 760 instructions are reachable in the conservative graph. This is graph reachability, not evidence that concrete inputs execute every instruction. Each of the 46 read pairs has exactly one retained defined writer. The separate forward may-origin calculation and backwards CFG kill/gen search agree at every read. The complete result retains the exact writer offset, origin classification, incoming predecessor origins, and a conservative origin-propagation witness for each pair.

The reconstructed 781 edges comprise 757 normal internal edges, 12 boundary-exit edges, three callee edges, and nine UD2 terminals. Analysis propagates only over the normal internal edges. It does not propagate a callee-return state, cross a range exit, or treat UD2 as an ordinary successor.

All nine shifts retain effective count alternatives 0, 1, and 2..63. No register value or branch predicate was used to discard count zero or an undefined alternative. The result retains AF/OF undefined origins where required; passing CF/ZF consumers does not imply that all six flags are always defined. Three abstract-data controls also passed, checking retention of zero/many shift alternatives, an unknown predecessor at a join, and termination at CALL.

## What this property means

The result establishes a finite must-defined origin property for the fixed saved instruction records and normal control-flow model: every possible retained origin of a reachable CF/ZF read is defined. The origins identify where a flag was produced. They do not establish the numeric flag value or the truth of a branch condition.

The separate entry-to-CALL HIA proof can compare its flag-reader and writer pairs with `prefixes[].consumers`. That cross-result connection still needs to be checked; this packet does not silently equate reaching-definition correctness with HIA value or branch correctness.

The model assumes accurate fixed decoded fields and architectural flag rules; entry at the declared prefix entry; normal completion of modeled nonterminal instructions; and no interrupt, exception handler, debugger, signal, or other asynchronous flag modification. Actual memory validity, outside-range reentry, returning callees, full caller behavior, CAS/IRQ behavior, and whole-kernel runtime remain outside the result.

## Original custody

`original-executions.json` retains the first invocation and complete original terminal, the output identities, source-review authorization, preparation terminals, original output inventory, and the final whole-file receipt join. The final saved-data custody reader completed in terminal `2f9989` with exit 0. It read complete source, input, result, stdout, and stderr; verified every full SHA256/Git identity; checked the stdout/result relationship; and retained the 46 saved consumer/writer rows. It did not rerun the checker.

The checker itself performed complete source/input postreads and a full result write/readback. The successful output directory contained only `flags-report.json`. The complete result was retrieved in eight bounded parts, assembled to its original Git identity, and read back in full from Git. The original report is preserved unchanged.

A runtime replacement had removed the previous local input path. The initial probe returned `FIXED_INPUT_NEEDS_GIT_RESTORATION` with zero mutations and zero checker invocations. The exact fixed report was then restored from Git, written to the owned data directory, and fully verified before execution. One metadata-preparation JavaScript cell also failed to parse before dispatch; its diagnostic is preserved, with zero external operations and zero checker calls. Neither event caused a checker retry.

There was one new flags-checker invocation and zero old-flags, decoder-program, compiler, target, or guest invocations. No Git ref was changed by this author. ROOT controls publication.
