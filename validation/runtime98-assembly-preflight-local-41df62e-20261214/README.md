# Original runtime assembly preflight: local evidence

Source commit `41df62e95019b35a366f2f8d2a0002f56cc118b8` passed the original
assembly preflight on 2026-12-14 at 20:36:22.312–20:36:33.866 UTC (11.553 seconds).
The exact command and complete original stdout/stderr are retained separately
and in the complete archive. The source checkout was clean before and after the command.

The gate compiled the original assembly once and independently inspected its
undefined-symbol set, every direct HIA call relocation and the unchanged original
assembly disassembly policy. The 164,960-byte object has SHA-256
`bc81332fe29aee40ee5e3b36caf2d9398b71fb96ab1e50d8358bb2a94582aa9a`.
All 32 expected undefined symbols match; each of the 27 original call targets has
exactly one PLT relocation, with no missing or unexpected symbol. All 488 captured
source inputs match their original Git blobs, lengths and SHA-256.

`complete-evidence.tar.xz` retains all 520 output files plus the three original
execution records: 523 original files and 524 archive members including the root.
All member bytes and file modes were reread against the original files. The
1,234,544-byte archive has SHA-256
`5f5dd2458a1dd0a59c9c863a4e76a890b1240cca0ed72174ed7733f9fb49fa30`.
The report is also retained as deterministic gzip; source and member inventories
remain separate for inspection. Packaging executes no compiler or subject.

This catches assembly-to-provider integration drift before expensive provider
builds. It performs zero HIA provider builds, zero HIA subject calls, zero
privileged executions and zero QEMU boots, and does not perform the full link.
The 97-target runtime matrix, PIO gate, final receipt, stack limits, original
rejection controls and all completion criteria remain required. Runtime 98 is
not qualified by this preflight; full Linux acceptance stays **HOLD** and
`full_hia_rewrite_complete=false`.
