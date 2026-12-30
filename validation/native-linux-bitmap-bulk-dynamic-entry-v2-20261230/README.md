# Dynamic bitmap bulk v2 Make and coverage entry

The completed dynamic LE64 bitmap zero/fill/copy qualification is now reachable
through the root and standalone Make fragment. The component implementation and
complete evidence are committed at
[`b909c48dbf5da522a1ee772e609a85a599e25db1`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b909c48dbf5da522a1ee772e609a85a599e25db1).

The shared entry offers nine complete bitmap campaigns. The README now links
thirteen completed component batches, and the coverage ledger appends checkpoint
279 while preserving every prior checkpoint and all other fields. The root
Makefile remains byte-identical to the parent; its default selects runtime102.

Four actual Make dry-run routes cover root and standalone qualification and
saved replay, including paths containing spaces. A separate actual root Make
saved replay completed in **30.609734026 seconds**, with exit 0 and empty stderr.
It checked the original 5,508 HIA and 4,274 void C observations and invoked the
trusted static decoder 27 times. It made **zero new HIA/C target calls, compiler
calls, library loads, or guest executions**. The original native report and the
114 qualification source inputs remain byte-identical.

Use `qualify-linux-bitmap-bulk-dynamic-v2` for a fresh complete campaign or
`replay-linux-bitmap-bulk-dynamic-v2` with the original saved report. Compiler
selection and retained-path requirements are described in
[the shared Make instructions](../../docs/native-linux-bitmap-make-v2.md).
The exact commands, process result, saved report, execution audit and coverage
comparison are retained beside this file. This entry change preserves the
separate requirements for default-runtime adoption and complete Linux acceptance.
