# Second reviewer source: exact saved operation labels

This packet prepares a new version of the independent saved-data reviewer. It has not been invoked. The first version's sole observation, original `fa4742` exit 1, is preserved under actual-01 READY `e77c74efc60e15fbbe4d8573a4fd9ac35c848679`; its gate was consumed by that failure.

## Exact change

The whole source differs in three places: a fresh data-02 output, a separate v2 method filename, and two strict label correspondences in `trace_rows`. The raw decoder uses `movabs` and `movzbl`; the saved proof trace uses `mov` and `movzx`. V2 accepts these labels only after binding complete immutable raw intervals to the following exact profiles:

- `48 B8` followed by eight immediate bytes, complete RAX64/immediate operand descriptors and one saved RAX64 register-write record.
- `0F B6 C0`, complete EAX32/AL8 descriptors including the high-32 zero annotation, and one saved parent-RAX write whose operand width is 32.

Both profiles must have empty saved memory-read, memory-write and flag-read lists. Other operation labels remain subject to the original strict comparison. No source or machine expression is interpreted by this revision. Full original object bytes, trace intervals, 29 input pins, all six guard/range/alignment obligations and resource limits remain unchanged.

The exact three edits reconstruct the complete source in both directions. Of 33 function definitions, only `trace_rows` and `main` changed; the third edit is the module-level output path. The first label-only diagnostic `6f86d2` returned exit zero but its tool response was truncated; the exact received response is retained without a complete-stdout claim. A different bounded operand projection `c3ac35` retained its complete response and whole-input afterreads. Neither diagnostic invoked an author, reviewer, decoder or target.

## Static preparation already completed

New data-only preparation source `dd9f139e271413b683f9963ce29196f4ee1424b0` ran once as original `986cc8` exit zero. It copied only the new source and recipe, parsed the new source AST without importing it, and checked 29 existing input files plus five immutable historical files. All 36 final receipts were equal or matched their new complete copy identities. The current 31 source/recipe/input files total 6472239 bytes. The data-02 directory and both review-02 streams remained absent.

The preparation's complete 37,922-byte report, 368-byte stdout, empty stderr and original terminal are retained. A distinct saved-data readback `ee882b` captured them without calling the preparer again. No prior failed reviewer, author proof, flags solver, decoder, target, compiler, guest, loader or owner was called.

## Remaining gate

ROOT must review this complete source, recipe, exact delta and preparation before a separately authorized unique first v2 observation. No successful six-shift/alignment independent actual review is claimed by this source packet. The first version and all its failure evidence remain immutable. A new run can be accepted only with its original outer exit zero, complete report/streams, no failure marker, and all 30 whole afterreads. A failure or unknown outcome is retained without replaying the same version.
