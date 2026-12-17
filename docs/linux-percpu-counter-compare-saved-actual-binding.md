# Actual evidence binding for the saved per-CPU comparison review

## Delivery state

This is a source-only binding of the existing saved-data reviewer to the
original successful model run. It does not run that reviewer, reconstruct a
new model campaign or provide a new numerical PASS.

The unbound source remains
`tools/review_linux_percpu_counter_compare_saved.py.in`, Git blob
`bee9162b86b0611dc43b1beeb4e866c581784968`. The new inactive source is
`tools/review_linux_percpu_counter_compare_saved_bound.py.in`, Git blob
`0ab67babea5ec3368a79e3e7968b92094d789294`, 105,439 bytes, SHA256
`f4e32309061d273babdcfa957554c6067f4a8cfd81d2b713a15e73a8f9c4aa54`.

The declared future active path stays
`tools/review_linux_percpu_counter_compare_saved.py`. No active alias,
workflow or ref is created by this package. The existing OWN_PATH check
therefore remains unchanged. A future reviewed CI package must place these
exact bound bytes at that path.

Only the complete `ACTUAL_PINS = None` assignment changes. The literal
relation stores its full before/after text and inversely restores all
83,749 unbound bytes. All 37 function definitions and the complete
73,902-byte suffix beginning at the first definition are byte-identical.
Imports, I/O, failure handling, source tables, caps and numerical rules
are unchanged. The new source remains below its existing 131,072-byte
self-read limit.

The independent review of the unbound source and the separate review of
this binding remain distinct qualifications. They are not manufactured
from this author's byte checks. No actual saved-review report exists in
this package.

## Exact original run and original evidence

The binding fixes run 50062842565, job 154337855690, attempt 1, at source
`d4128f288f4be9fa0cad981fafe18a7062bed661`. The original workflow is
`.github/workflows/linux-percpu-counter-compare-source-model.yml`.
The retained official responses identify one completed successful job
and ten successful steps.

The six original evidence files retain their complete raw identities:

| Role | Original Git blob |
|---|---|
| api-run.json | f0c8e6ff994e5186b6fdf0cea8fe40fc43c3f1a0 |
| api-jobs.json | 7c0985506902bfdc31895339464831ef612cef19 |
| api-artifacts.json | e22d1cb0bcd67df56e7920ddced64b63979a5975 |
| job.log | ec22af4b3300f72d5bc1ec1b7ac2ba6ac3b4bc3c |
| archive-manifest.json | ed837d318f475a025c590c710060330b86971d91 |
| evidence.tar.gz.b64 | 2b00f503138c6ace7e3142533fa825dc67828284 |

Their repository prefix is
`validation/linux-percpu-counter-compare-source-model-ci-50062842565/`.
The actual descriptor is
`compatibility/linux-percpu-counter-compare-saved-actual-pins.json`,
Git `e7d92818dc185f25136fe9e9af760f6b78bc567e`, 21,695 bytes, SHA256
`01e826193fe1e9dd07fcc668c0e7484fb8a15bf6641989df2defbdfd857480fc`.

The complete original gzip is 1,081,026 bytes,
Git `fa7181e8b9d52cba885237e367fb4284b62326fd`, SHA256
`99183f6e27b30043cec9b89d208fb30d8452202444a264f0bc9eb5094c5b7c9c`.
Its 4,945,920-byte tar holds exactly 64 regular files and 4,895,570 payload
bytes. Each original member has mode 0600.

All four complete FILE/PART exports in the original log were decoded and
matched byte-for-byte with the original gzip, original manifest and two
original reports. The log's 352, 6, 13 and 8 parts respectively are
transport facts, not model calls.

The original model report is
`82350c2e82440dd573066391075e0c0031d6b589`; the original CI report is
`cf2c1c3114d3a18776b450a36f68e064fce57036`. Root's existing custody
report is `e0a8ce5a3ab83f53b8d2f6af457f53123ef214e9`.
Those original files were not overwritten or reserialized.

The GitHub artifact API identifies the outer ZIP and its digest. This
binding preparation did not download or decode that outer ZIP again.
It decoded the complete logged gzip/tar data with the already retained
generic byte utility and checked every original member identity and mode.

## Membership and source closure

The original 64-member set is fixed as follows:

- 30 model files: 25 original source snapshots, case inventory, compressed
  full trace, attempt ledger, trace-record index and model report.
- 29 original CI input snapshots.
- Original stdout, stderr, invocation-start receipt, invocation-result
  receipt and CI report.

All 29 CI source identities match the existing source catalog. Every one
of the 25 model input copies also matches its corresponding CI copy in
complete bytes. The future reviewer reads the same 29 source files,
its own bound source and the six raw evidence roles: 36 original input
paths in total.

This package does not expand the source set with new authority providers,
callbacks or executable artifacts. It changes no model, HIA source, ABI,
compiler, lock, validator, profile or archive limit.

## Whole original statistics container

The descriptor preserves the complete original `saved_trace_readback`
object as `saved_statistics`. It does not replace that object with its
nested `counters` map. The ten original container keys are:

- HIA_calls_during_readback
- all_original_row_bytes_reread
- all_roots_oracle_and_receipts_rechecked
- counters
- decisions
- phases
- rows
- sha256
- statuses
- uncompressed_bytes

The original records report 2,207 ordinary returns and 6 pre-entry alias
refusals, for 2,213 saved rows and 4,426 ledger events. The raw trace
identity is 10,396,263 bytes, SHA256
`127604f58f4f3aed923a99b2724cea35aa7889a93dd0d108c739d472b3852e7f`.
These values bind an existing original report. They are not results of
running the new saved-data reviewer.

No inner trace gzip was decompressed in this binding preparation. No
input recipe was enumerated, no input/output oracle was re-executed and
no HIA parser or source-model dispatcher was called. The new descriptor
contains only exact bounded integers, booleans, strings and original
identity maps; original raw JSON bytes remain retained separately.

## Future review and limits of this binding

A later, independently reviewed invocation may run the unchanged
saved-data logic once with isolated Python -I -S -B, the complete source
checkout, all six original raw evidence files and a fresh output
directory. Its future success interface remains:

- schema `heptakernel.linux-percpu-counter-compare-saved-data-review.v1`
- status `SAVED_DATA_NUMERIC_REVIEW_PASS`
- `original_model_receipt` and `original_CI_receipt`
- full original readback flags and explicit zero model/native execution
- new `report.json` and `checked-records.jsonl`

That future invocation has not occurred here. The earlier unbound source's
comment about stopping on missing pins describes that earlier form; this
revision merely supplies its exact actual descriptor and stays inactive.

Route 1 still requests an authentic raw precise sum; its zero placeholder
does not mean equality. C signed-overflow and abs(S64_MIN) target
equivalence remain OPEN. Current CPU counts, batch producers, captured
sum authority, configuration, READ_ONCE, locks, IRQ/migration protection,
counter updates, native code, caller selection and runtime activation
remain unqualified. Full Linux acceptance remains HOLD.

This work performed only source-text transformations and original-byte
custody checks. Python AST, fixture, reviewer, model, HIA, compiler,
linker, native, provider, guest and CI execution counts are all zero.
