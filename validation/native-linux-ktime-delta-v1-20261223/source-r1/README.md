# Linux ktime delta source qualification

This packet records the independent supplied-value ktime_us_delta and
ktime_ms_delta leaf against Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
The selected x86-64 LP64 kernel build uses its documented
-fno-strict-overflow/-fwrapv semantics without a later overriding flag.

## Actual result

The single approved source request completed with exit 0:

- job: 1a2a2b1d41c-d253-12a8d
- 26 methods: 12 author/provenance and 14 model/text-interpreter controls
- 3314 complete-word corpus observations, 9 semantic-mutant observations
- 28 declared and actually read project inputs; 6 loaded project Python modules
- all 28 source bytes and modes unchanged
- 335-byte outer stdout and empty outer stderr
- 89-byte inner stdout and 4079-byte complete unittest stderr
- zero blocked execution events
- zero C/HIA compilations, decoders, gates, native loads/calls, guests or
  privileged actions

The named corpus accounts for 3395458 interpreted IR steps and 212096 checked
shifts spanning 0 through 63. Its maximum is 1127 steps per call. Auxiliary
literal, parser, property and mutant controls are separate; those figures do
not claim to count every interpretation performed by every method.

## Source and semantic boundary

Two new public wrappers first perform a wrapping raw-word subtraction and then
call their private unit conversion. Four complete functions are retained by
rename-only inversion from the fixed units source. All six functions form
20 blocks and 76 textual instructions. Two u64 inputs and one raw-u64 signed
quotient are the entire interface. There are no imports, buffers, time reads or
state.

The mathematical reference uses wide signed subtraction and one correction to
the signed 64-bit interval, then magnitude division and sign restoration.
Division truncates toward zero, including S64_MIN. Negative result words are
data, not errors. Difference exactly 2^63 is an explicit exception to ordinary
argument-swap antisymmetry. The selected Linux overflow contract is established
by complete fixed Makefile and atomic_t documentation, not assumed from ISO C.

The source lock retains complete semantic, type, word-size, flag and
documentation files. It does not claim a recursive Linux C compilation
closure. No actual Linux C build was performed.

## Complete saved material

raw-evidence.tar.xz is 238260 bytes, SHA256 0b21bdf25577ee27a259e2d3d78cfc2032e672407d4e93caf1b75a0fdd539fa0.
It contains 128 regular members and 3365027 uncompressed file bytes.
manifest.json binds every member's name, complete bytes, Git identity and mode.
readback.json records the complete archive/member reread and unchanged original
sources.

The archive includes:

- source/: all 28 fixed source inputs, including all upstream data
- pinned-source-preparation/: complete original pin inventory and gap review
- candidate-preparation/: complete draft review, driver, exact request and
  source identities
- candidate-publication/: actual Git create receipts and unchanged-input
  persistence records
- source-controls/: original PASS report, complete stdout/stderr, 28 exact input
  snapshots, full interpreted-corpus JSONL and semantic mutants
- original-jobs/: complete original durable directories of the two source
  preparation jobs, packet persistence job and the single source-control job
- execution-metadata/: complete retained tool request, start, terminal, stream
  and file-read responses

Prepared documents remain at their original bytes, including their original
not-yet-executed status. The source-controls report and this post-run summary
record the later actual result. All full-width integer JSON and H payload text
remain intact.

The final packing job's own complete command and terminal streams are a
separate pack-command-records.json, because its terminal cannot be included in
its own in-progress archive. Packing does not rerun author, models or any
interpreted source.

## Limits

These are source/provenance/model results. Compiler acceptance, object
metadata, ordinary prelink, native returns, complete stack bounds, clock
provenance, syscall routing and default-runtime integration remain separate.
No existing source cohort, shared native registry, Makefile, workflow or main
reference was changed by this work. Full Linux acceptance remains HOLD.
