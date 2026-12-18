# Owner separator admission repair

## Exact scope

The broad-owner source receives twenty single-byte LF deletions, and the RWF source receives five. Each deletion removes only the second LF in a unique `end\n\nfn <complete header>\n` context. Raw and views forms are stored independently: fifty physical deletions represent twenty-five corresponding source boundaries. All eighty-two broad-owner and seventy RWF complete function definitions remain identical, including the end line and its first LF. Headers, exports, parameters, effects, instructions, calls, branches, stores, and return values are unchanged. The original inputs remain in history.

## Binding to the actual compiler

The full original ordinary compiler authoring source is 112,764 bytes, Git 834634b9b6b07982aac32a084620ca3c4ba36b6b. It was recovered from the complete previously qualified ordinary toolchain archive. Its original candidate-self source is also preserved. The witness file includes complete original compile, parse_function, next_token, expect, and fail definitions with source offsets and three identities.

The actual scanner skips byte 32, not byte 10. LF is returned as an explicit token. parse_function consumes `end` and exactly one LF. A second separator LF therefore remains the current token. The compile loop accepts another function only when that token is fn; otherwise it next expects EOF. expect writes fail code 45 if the token differs, provided no previous error has already been recorded. fail preserves the first error and its source position. Removing the surplus LF makes the next token fn without changing a function body. The complete source now contains no double LF.

This is a source-level derivation from the original compiler bytes. The previous actual compiler call reported process exit 2 and empty stdout/stderr. It did not expose the internal error code or position. The new packet does not claim that internal 45 was measured, or that no earlier independent gate could have failed. A new original-compiler attempt is still required.

## Earlier reachability finding

The previously removed 235-byte unreachable badfd block was a real independent violation of the original graph-reachability gate. Its deletion and the original failed reports remain preserved. Available actual output does not establish that reachability was the first gate hit. In particular, an earlier surplus LF can stop the initial function-discovery pass before later function or graph checks. This packet corrects that attribution without changing old evidence.

## Behavior and profile preservation

These changes preserve the previously reviewed lowering's complete definitions; they repair external separators which are outside those definitions. They do not claim token-stream equivalence between a rejected source and an admitted source. Public ABI, disjoint/stable caller obligations, phase/opcode partitioning, inactive-buffer behavior, error/status handling, and write order are inherited unchanged from the prior source packets. The views transformation remains the exact original header/export transformation; the raw and views bodies remain identical. Compiler/profile/node/stack limits are unchanged.

## Observer binding and future evidence

The reviewed views3 observer changes only the two fixed source SHA literals for original15 and original21. Original19 RAM, all function definitions, exception handling, original compiler_call/canonical_object helpers, two 120-second calls per module, and output layout remain identical. Its source-level exact inverse recovers 0cff87d1155243d328ea9c95cc3da8c406649600. New compile, object, native, and whole-stack results remain null. No compiler, linker, Analyzer, native entry, guest, or kernel activation was performed while creating this packet.
