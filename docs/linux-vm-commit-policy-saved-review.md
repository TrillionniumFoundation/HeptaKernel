# Linux commit-policy saved-data review template

This is an inactive source-only reviewer for the frozen ordinary VM-commit
source-model campaign. It does not run that campaign again. The candidate
lives at `tools/review_linux_vm_commit_policy_saved.py.in`;
the intended active name is the same path without `.in`.

The current source keeps `ACTUAL_PINS = None`. Its main entry stops with
`HOLD_UNBOUND_ACTUAL_EVIDENCE` and exit code2 before reading the
evidence/source files, constructing the mathematical fixtures or creating an
output directory. No successful saved-data review has been produced. The
source has not been Python-AST parsed or executed in this delivery.

## Fixed original material

The original campaign is Git blob
`7ee499965b3cd57fc394a1210b7a4e6b98fad38d` and the unchanged source model is
`17640f77dd5ccaeb1a67042ca2006145cf1b286d`.
The subject is `11efcc3e6e56253c1996d1fbfa4c3f66c72429f5`.
All three are read as original bytes. The reviewer has no dynamic module
loader, Python code evaluator, HIA parser, source-model call, subprocess,
compiler, linker, library load, provider or guest entry.

The finite input recipe is a literal name adaptation of the original
campaign's pure `enumerate_cases` function. Seven documented replacements
rename the function, helper references and scalar/export constants. Reversing
them restores its complete 8,711-byte definition exactly. This preserves the
original planned fixtures and RNG draws; it does not claim that an independent
set of fixtures was invented. The recipe has not been enumerated in this
source delivery.

The result oracle is separate code. It computes the C low 32-bit integer
conversions, signed 64-bit comparisons, modulo 64-bit arithmetic and direct Python
integer `//100`. It does not implement or replay the HIA quotient
recurrence. In particular:

- The ratio product is reduced modulo 2^64 before division. A negative low 32-bit
  ratio has the C unsigned-long conversion before multiplication.
- A nonzero kbyte limit is divided by 4, and swap is added modulo 2^64.
- ALWAYS returns the numeric admission projection without reading unrelated
  observation fields.
- GUESS compares the request as unsigned bits against wrapped RAM+swap.
- Strict admission applies the optional admin deduction and the smaller of
  total_vm/32 and user_reserve_kbytes/4, with the original signed 64-bit comparison.
- The supplied committed-counter word is already the documented helper-result
  bit pattern. The reviewer does not add requested pages again or silently
  clamp a negative non-SMP observation.
- A numeric refusal records u64(-12), rollback flag 1 and the original request
  bits. It does not perform real accounting or rollback.

## Complete future evidence

A later reviewed revision must bind one actual successful development-branch
run, its original raw APIs, full job log, complete gzip bytes, all member
identities, the ordinary case count and the complete saved-summary projection.

The fixed CI source draft is runner
`1db5420b06615d4df2b93f64a8ee132ed6ccdd5a` and workflow
`c137d873903aa384190944c5e6f6fdeaac65a793`.
The three-literal pin change from the earlier runner 918ba draft is reversible;
no math, fixture or custody logic changed in that update.

The complete successful inner archive has 43 regular files:

| Group | Files |
| --- | ---: |
| Original model directory: 15 inputs, four artifacts, report | 20 |
| Complete CI input snapshots | 18 |
| Original driver stdout and stderr | 2 |
| Original invocation-start and invocation-result observations | 2 |
| Original CI report | 1 |

The 18 CI inputs consist of the 15 model inputs, the independent campaign source
review and the exact CI runner/workflow bytes. Their full frozen inventory is
in `source-plan.json`, totaling 385,549 bytes.

The data-only CLI accepts:

```text
python3 -I -S -B tools/review_linux_vm_commit_policy_saved.py \
  --root EXACT_CHECKOUT \
  --evidence PINNED_EVIDENCE_DIRECTORY \
  --output FRESH_REVIEW_DIRECTORY
```

The evidence directory must provide the six named pinned inputs used
by the reviewer: `api-run.json`, `api-jobs.json`,
`api-artifacts.json`, `job.log`,
`archive-manifest.json` and `evidence.tar.gz.b64`.
Their actual hashes are intentionally unbound in the present template.

The log must contain every original chunk for all four exports:
`evidence.tar.gz`, `archive-manifest.json`,
`run/report.json` and `run/model/report.json`.
The reviewer checks full raw identities, ordered 4096-character parts,
single-member gzip CRC/ISIZE, USTAR checksums, names, modes and all 43 full member
payloads. It does not extract or execute archive members.

The official outer Actions artifact ZIP is recorded by its API/log metadata.
This reviewer does not download that outer ZIP and must not report an
independently computed outer-ZIP digest. It independently decodes the complete
inner archive exported in the original job log.

## Saved-record checks

Every original JSONL row remains tied to its full row-index identity and to the
complete decompressed trace digest. For ordinary rows, the reviewer rebuilds
the original pure input recipe, checks all before/after payload and guard bytes,
uses the separate integer oracle, and derives the ordered byte-access digest.

The original receipt's limits, function roles, eight-byte helper counts,
bounded division counts and tick bookkeeping are checked as saved numerical
observations. The optional division reduction count is compared with the
population count of the independently computed quotient. This is not an HIA
instruction dispatcher, a new source validator or a replacement interpreter.

All six alias cases retain their complete 256-byte allocation and exact
overlapping-view geometry. They must have zero source entry, zero return, zero
steps and zero accesses. These are pre-entry contract refusals and are never
added to the ordinary return count.

The entire attempt ledger is compared byte-for-byte in order, including each
start, ordinary return and pre-entry refusal. Aggregated phases, decisions,
statuses, original steps, maxima and complete-buffer counts must agree with
the original report and the new frozen actual-result descriptor.

A future successful run writes `checked-records.jsonl` and a new
`report.json` under a fresh output directory. It rereads every original
input and the complete new output before the last summary. On failure it
attempts to remove any unverified new PASS before fallible inventory/report
work, records cleanup errors, and keeps original inputs untouched.

## Qualification boundary

This package contains a source candidate and actually observed generic
JavaScript byte/text comparisons. It has no Python syntax result, fixture
execution, saved-data PASS, HIA run, compiler result or CI result.

Even after a future saved-data review succeeds, its conclusion will concern the
finite saved ordinary source-model transcript. It will not establish native
behavior, real MM ownership, authenticated capability state, synchronized live
snapshots, per-CPU accounting, atomic publication or whole Linux acceptance.
The complete original model is retained as evidence; it is never rerun here.
