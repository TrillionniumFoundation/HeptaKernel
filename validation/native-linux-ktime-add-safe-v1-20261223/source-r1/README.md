# Linux ktime_add_safe: complete source/model evidence

The HIA component implements the fixed Linux ktime_add_safe definition with
one full-word scalar result, two scalar arguments, five blocks and 16 source
instructions. Its independent closed-form model covers every raw input pair
under the selected Linux x86-64 representation.

Fourteen source checks passed in job 1a2a29ee295-d253-1281f, with authoritative
exit 0 and complete outer stdout/stderr of 406/0 bytes. The complete inner
test stream is retained. All 24 declared source files were read, bound and
preserved with complete original modes and snapshots.

The original JSONL contains 12,033 input pairs and full expected/observed
return words, including the actual block paths. Additional checks include
19 literal goldens, eight distinguishing semantic mutants, twelve rejected
source variants and exhaustive 2- through 8-bit versions of the signed
partition (87,376 pairs). These finite checks accompany the full-domain
algebraic derivation; they are not an exhaustive 64-bit execution.

The text interpreter recorded 12,060 returns, 21 parses and 121,190 interpreted
instructions. Actual path counts were 5,562 initial fallbacks, 1,542 left
comparison fallbacks, 1,542 right comparison fallbacks and 3,387 direct returns.
These are source interpretation counts. There were zero new HIA/C compilers,
decoders, gates, subject loads, native calls or guest executions.

The independent review found one pre-execution R1 test defect: TIME64_MAX
and KTIME_MAX share the same right-hand substring. R2 changes the mutation
needle to the whole KTIME_MAX line, preserving all other source and expected
behavior. R1 was prepared but never tested. Its original test file, manifests,
driver, exact request and preparation records remain intact in the capsule.

The archive retains all source files, fixed inputs, both preparations, the
complete original control report, full-width JSONL, model evidence, private-copy
mutations, source snapshots, independent read-only review and inputs, and all
four original durable job directories. Original integer-bearing JSON is
archived as exact bytes; raw tool JSON is stored as unparsed text.

The complete archive readback checks every member's bytes and mode, every
original path and every source snapshot. The pack command and its future
terminal/streams are retained separately to avoid a circular archive identity.

This closes the component's source/model stage. Compilation, native execution,
generic registration and default kernel runtime integration remain subsequent
stages. Repository-wide Linux acceptance remains HOLD.
