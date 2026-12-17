# Saved-data review for the per-CPU add_batch plan and retry snapshots

## State and inputs

This package supplies an inactive pure-data reviewer, `tools/review_linux_percpu_counter_add_batch_saved.py.in`. Its active role is `tools/review_linux_percpu_counter_add_batch_saved.py`, but this package neither creates an active workflow nor schedules a run. The source is a51d1edf7144c5e7c5c0c490091fbe33b2d296a0 (79031 bytes, SHA256 dc88706f1e63376d269f1caf57b9c4459a487a97da7fe36b1e5b1e73584f032e).

`ACTUAL_PINS = None` is intentional. The first gate rejects an unbound source before opening input files, decoding archives, making fixtures, or creating output. The fact that a successful upstream model has now been observed does not silently populate this gate. A later separate, independently reviewed literal change must identify the six raw evidence files, exact original archive, all 59 members and modes, exact upstream count, raw trace identity and complete reported statistics.

The new code has not been parsed with Python AST, imported, enumerated or executed. No model, original HIA entry, compiler, linker, library, provider, guest or CI was run during this preparation. The source catalog distinguishes complete fixed source reads from four original JSON interface reads. Those original JSON bytes were read unchanged; the inner case gzip and per-case arithmetic have not been processed by this package preparation.

## Frozen derivation

The immediate ancestor is the reviewed fold saved-data source `6b79c345ba573f11ceb37767ae4edf1724fc34e6`, 72,840 bytes. The complete relation carries 16 unique full-text substitutions: one header and 15 complete definitions. Applying their inverses in reverse order recovers every original byte. The ordered 37 top-level definition names are unchanged, and 22 complete definitions are identical.

Those unchanged definitions retain strict JSON, bounded ordinary-file reads, whole-byte identities, base64 and complete log exports, original BOM-aware log handling, guard construction, little-endian word packing, ordered access hashing, output write/readback and cleanup behavior. `unpack_archive` retains the original gzip/USTAR/CRC and byte checks while changing the exact member set from 63 to 59. The GitHub success/artifact role and report schemas are changed only to the fixed add_batch component.

The finite input recipe is copied from the frozen a2cc driver with six explicit literal substitutions. They rename the function and local helpers/constants and expand the original initial signed-low32 conversion into its arithmetic expression. The relation reconstructs the entire original recipe as text. No original module is loaded, no HIA source is parsed, and no input recipe was enumerated in preparing this package.

## Original files that a future run must bind

| Category | Complete ordinary files |
| --- | ---: |
| Model source inputs | 23 |
| Model files, including all inputs and its five output files | 28 |
| CI source snapshots | 26 |
| Original child stdout and stderr | 2 |
| Original invocation-start and invocation-result receipts | 2 |
| Original CI report | 1 |
| Complete original CI archive | 59 |

The 26 CI source inputs are the model's 23 exact inputs, its real independent driver review `3382d9e159a905ba4af6a6880056f93909532725`, the original collector `ada7d1883fdc4fa34d93490bb75a37c48ec4dea9`, and the original workflow `5dbf6e9692b3f575780057e323f7cde73c6ede64`. The reviewer's own source is read and bound separately. The source catalog adds three ancestry/review references for source review; it does not pretend these extra references were part of the original CI archive.

The six future evidence files are raw run API, jobs API, artifact API, job log, archive manifest, and complete gzip base64 transport. All four original FILE/PART exports must reconstruct exactly and agree with the manifest, raw archive and both original reports. Every original archive member is required at mode 0600. Every source snapshot must agree with the current frozen source bytes and the original model/CI reports.

The original model's five non-input files remain complete: `report.json`, `case-inventory.json`, `cases.jsonl.gz`, `attempt-ledger.jsonl` and `trace-record-index.json`. Neither sampling nor a hash-only replacement of the stored roots is accepted.

## Independent numeric relation

Both public snapshots produce five little-endian u64 words on success. The plan takes exactly 24 input bytes; the retry takes 32. Both require exactly 40 output bytes. Shape refusal returns the private u32 code 1, preserves all output bytes, and performs no payload loads or stores. Success returns 0.

Let W be 2^64. For a plan, the effective cursor is the supplied full-width cursor. For a retry, it is:

```text
cursor - (cursor modulo 2^32) + (fresh_observation modulo 2^32)
```

This keeps every bit of the old upper half and replaces only the low half. The fresh low half is not sign-extended. Its supplied upper half is ignored. This corresponds to the chosen conditional size-four failed-CAS observation contract; it does not authenticate a live failed CAS.

The independent oracle then computes:

```text
sum_bits       = (effective_cursor + amount) modulo W
magnitude_bits = abs(signed64(sum_bits)) modulo W
batch          = signed32(batch_word modulo 2^32)
slow           = int(signed64(magnitude_bits) >= batch)
```

The five output words are slow-route flag, effective cursor, sum bits, expected low32 and desired low32. A retry re-evaluates the threshold. The retained finite recipe includes cases where a failed-CAS observation sends the next numeric decision toward either route; no assumption that a retry is necessarily slow is introduced.

The source's S64_MIN absolute-value wrap rule is retained exactly. Its wrapped magnitude is again a negative signed64 value, and the route follows that declared rule. Equivalence with the original Linux C target at this corner and equivalence of signed-overflow behavior remain OPEN. This reviewer adds no Linux numeric refusal and does not convert a bit-vector agreement into a C compiler proof.

A local-CAS route produces operands only. A protected-slow route still needs the real protected fresh-local read, locking and actual publication elsewhere. No CPU identity, migration exclusion, IRQ state, lock ownership, live memory producer, SMP atomicity or counter update is established here.

## Complete saved roots and access sequence

For each ordinary row, the reviewer independently reconstructs the declared input, initial output poison and all guards. It compares both complete before/after allocations, including their identity fields and payload/guard bytes. It derives every successful output byte from its own arithmetic, checks refusal preservation, and verifies input immutability.

The ordered access digest is rebuilt from the expected schedule: all 24 or 32 input bytes, in word/byte order, precede the complete 40 output bytes. Shape failures have no payload accesses. The saved read/write totals, written positions, expected read-word offsets and original access SHA256 must agree.

Each public export has same-start, one-byte-tail and one-byte-head alias cases. All six are contract refusals before HIA entry, with zero steps, no accesses and complete allocation preservation. They are kept distinct from ordinary HIA returns.

The entire original case inventory, every raw trace line and its original identity, the complete row index, and the two ordered ledger events per attempt are checked. The successful output `checked-records.jsonl` records each original row identity and the independent result; it does not replace or rewrite an original trace.

## Fixed receipt algebra

This is bookkeeping for one fixed five-function source and the unchanged source model. It is not an HIA parser, dispatcher or a new language validator. The original tick rule is function entries + twice block entries + body operations. The twice-block term includes each terminator tick.

A word reader contributes one function entry, 19 block entries and 100 operations. A word writer contributes one function entry, 19 blocks and 92 operations. A successful plan uses three readers; a retry uses four; both use five writers and one private plan helper.

| Path | Function entries | Block entries | Body operations | Steps | Maximum depth |
| --- | ---: | ---: | ---: | ---: | ---: |
| Shape refusal | 1 | 2 | 8 | 13 | 1 |
| Plan, s negative branches | 10 | 161 | 801 + 2s | 1133 + 2s | 3 |
| Retry, s negative branches | 11 | 180 | 908 + 2s | 1279 + 2s | 3 |
| Pre-entry alias | 0 | 0 | 0 | 0 | 0 |

Here s is the count of negative-batch and negative-sum branches, between 0 and 2. Each negative branch contributes one constant and one wrapping subtraction. The implementation checks all fixed function, block, branch and operation counters, not just the final step total. The source relation includes the six manually derived success rows. These rows are source arithmetic, not newly observed model returns.

## Limits and evidence handling

The inherited reviewer limits remain 3,000 ordinary cases, 64 MiB uncompressed trace, 65,536 bytes per trace line, 128 MiB per evidence file and 160 MiB for its decoded outer tar. These are the original saved-review reader limits. The original model's 2,000,000-step/depth-32 limits are checked in every receipt. Original collector/compiler limits are not modified.

Successful inputs are retained and reread after the data checks. New checked-record bytes are reread in full before the final report. The original output write/readback helper, final input/output reread and BaseException failure closure remain. An unverified review PASS is removed on failure where possible, cleanup failures are recorded, and a distinct failure receipt retains the available partial-output inventory. Originals are never rewritten.

The future successful report schema is `heptakernel.linux-percpu-counter-add-batch-saved-data-review.v1`, status `SAVED_DATA_NUMERIC_REVIEW_PASS`. It keeps the exact `original_model_receipt` interface, all-original-bytes-reread flag, raw-JSON-unmodified flag, and ten explicit zero parser/model/driver/author/compiler/linker/native/library/provider/guest execution counters. The only new successful files are `report.json` and `checked-records.jsonl`.

## Already observed upstream state, separately attributed

Root has reported complete original custody for run 50021174663, job 154194763929, source 920dfa96c961ca8e824b09c854e153947b3db988. This preparation read the exact original model report `43f1ca895e82129f5e41a34c6a310174484ccaaa`, CI report `13366f601dd54e3e7d2800daa9b868a16a950c3d`, manifest `888c6d954b6be64b0288d224af528589660a3618` and root custody report `3ecb694860b69d3041bdb18b7438dbc748a77f1c`.

Those raw reports state 2,764 ordinary returns, six pre-entry refusals, 2,770 complete records, 5,540 ledger events and one 5.866346-second model child. They also state 23 model inputs, 28 model files, 26 CI sources and the full 59-member archive. The literal input tables and member names were compared with those reports as data.

These are original upstream observations. The new reviewer has not processed their case gzip or produced a numeric review. Its ACTUAL_PINS, actual review result and future execution remain absent. Original model success and root custody are preserved without being relabeled as the new reviewer's success.
