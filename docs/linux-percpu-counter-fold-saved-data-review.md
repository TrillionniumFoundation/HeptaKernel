# Saved per-CPU fold evidence review

This is an inactive source-only reader for a future completed ordinary fold
source-model campaign. Its source is
`tools/review_linux_percpu_counter_fold_saved.py.in`; the declared active
path omits `.in`. The literal `ACTUAL_PINS = None` stops the program before
it reads source or evidence files, creates an output directory, or enumerates
the input recipe. No fold model result, CI run, actual trace or numeric-review
PASS is supplied by this package.

Preparation used full original text, JSON inventories, byte identities and
literal source comparisons. There was no Python AST check, Python import,
fixture enumeration, HIA parsing or interpretation, compiler, linker, native
entry, provider, library, guest or CI execution. Independent source review is
a separate result. Actual execution, if later authorized, is only a saved-data
review; it does not call the original driver or core.

## Fixed sources and provenance

The subject is the 5,300-byte HIA source
`33a2d22c66ee75466e992dd2f8aa278023b9ebe7`, with ABI
`77bb4ddcdea54d521fa13224f9e5acdbae75ca29`. The frozen driver is
`ca17ac609dc193062e2bd3777a63704019a557fd`, and its original core remains
`17640f77dd5ccaeb1a67042ca2006145cf1b286d`. These files are read as data only.
The model source review is
`869feab74d9b8d7f3ccfa6d5d87ff411ded3b78f`; the separate root review is
`9425ad39d6bef8407b03a18e9396ffcd150c8fea`.

The saved-data reader derives from the entire 73,883-byte batch reviewer
`b225a7d3ad6d6a406922f19eeb0ee261bc632ff5`. Sixteen unique literal patches
recover that entire original file in reverse. There are still 37 top-level
definitions, of which 22 are byte-identical to both b225 and the earlier generic
reviewer `8dd8c67cede34f057937e879c084fe6b288ee06b`. In particular, the byte
identity, JSON, regular-file, exact write/readback, guard, access-digest,
canonical base64 and complete log-export readers are unchanged. No generalized
HIA evaluator or validator was added.

The original `recover_log_files` continues to decode with `utf-8-sig`.
The final-summary reader also retains that BOM handling; only its expected
archive member count changes. The USTAR reader changes only its exact required
membership bound and description from 47 to 63. Original path, regular-file,
mode, gzip CRC/ISIZE, USTAR checksum, whole payload and trailer checks remain.

The source catalog lists 33 complete fixed inputs, totaling 816,709 bytes.
Twenty-eight are the future original CI inputs (625,936 bytes); the others
record the two old reader sources, the root model review, the CI source review
and the reviewed CI input catalog. All original identities were checked from
complete raw bytes. None of those counts is a claim that an actual fold
archive has already been produced.

## Independent fold relation

The single export is `native_linux_percpu_counter_fold_snapshot`.
The public snapshot takes a 24-byte readonly input and a disjoint 16-byte mutable
output. A malformed shape returns private status 1, reads and writes no payload
byte, and preserves the whole output. The successful status is 0.

For an admitted shape, read three little-endian u64 bit patterns at offsets
0, 8 and 16: global, local and amount. Interpret global and amount as signed64.
Interpret only local's low 32 bits as signed32, ignoring all upper local bits.
Add these three mathematical signed integers without intermediate clipping and
reduce once modulo (2^{64}). Write that result as the first u64 and write an
entire zero u64 as the second word. This is a numeric snapshot relation.
It does not acquire a live counter, CPU identity, guard or lock.

The new oracle uses explicit signed-width conversion and one final modulo;
it does not replay the HIA instruction graph or dispatch instructions. It
checks both complete output words, not just the global result. Its independent
access projection is all 24 input bytes in offset order followed by all 16
output bytes. Each event contributes the original ASCII tuple
`read:input:position:byte\n` or `write:output:position:byte\n` to SHA256.
Both ordinary allocated roots and their 32-byte prefix/suffix guards are
reconstructed and compared byte for byte with the saved before/after records.

No unit conversion, saturation, second clamp, fast path, CAS or CPU-mask
selection is added. Signed local extension is separate from the unsigned
wire representation. High local bits cannot affect the value or the selected
sign branch.

## Fixed saved-receipt algebra

The reader checks the complete original receipt field set, original limits
of 2,000,000 steps and depth 32, exact function/block/branch/operation maps,
byte counters, written positions, no loans, and the independent access digest.
It retains the original tick identity:

`steps = function entries + 2 * block entries + body operations`.

The following values are derived from the fixed source, not measured here:

| Path | Function entries | Block entries | Body operations | Steps | Maximum depth | Reads / writes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Shape refused | 1 | 2 | 8 | 13 | 1 | 0 / 0 |
| Local low32 nonnegative | 6 | 99 | 509 | 713 | 2 | 24 / 16 |
| Local low32 negative | 6 | 99 | 511 | 715 | 2 | 24 / 16 |
| Caller-alias refusal | 0 | 0 | 0 | 0 | 0 | 0 / 0 |

Each of the three word reads visits start once, loop nine times, byte eight
times and done once, contributing 100 body operations. Each of the two word
writes has the same block counts and contributes 92 body operations. The public
nonnegative path contributes 25 body operations. Negative sign extension adds
one constant and one wrapping subtraction; it adds no memory access or
function call. These facts explain 509 versus 511 body operations. The full
positive operation map is checked, including all 82 casts, 82 wrapping adds,
45 helper comparisons and 40 multiplies. Unknown extra saved operations cannot
pass merely because a total happens to match.

The three alias records are separate caller-contract refusals, with no HIA
entry or return. Their complete 256-byte backing allocation is checked, along
with the exact same-start, one-byte-tail and one-byte-head spans for 24-byte
input and 16-byte output. They are not counted as subject successes.

The finite input recipe retains the original names and ordering. It covers
all individual bits in all three words; signed64/global/amount and low32 local
edges; every upper local bit and complete upper patterns; local/amount and
full-sum cancellation; deterministic mixed full-width data; complete output
patterns; shape sizes and shape-before-local-content refusals. Static loop
lengths imply 1,793 ordinary inputs (1,723 valid shapes and 70 shape refusals),
plus three aliases. The recipe was not enumerated during preparation, and these
numbers are not an actual invocation receipt. A future run must bind its real
count, then match the complete original inventory, trace rows and attempt ledger.

## Original CI and archive interface

The CI runner and workflow have been independently source-reviewed as
`0bec83a46243f4983d9e2406058d912733a5993b` and
`f5d1b550b7e0c87b81892f2e478cf2e49532ee63`.
The review is `b83f629d8998fa0dcb6f84345e68d1c2b57fe4b7`.
Their source-derived successful layout is:

| Retained original group | Files |
| --- | ---: |
| Model: 25 input snapshots, four data artifacts, one original report | 30 |
| CI input snapshots | 28 |
| Original child stdout and stderr | 2 |
| Original invocation start and result | 2 |
| Original parent report | 1 |
| Total USTAR regular members | 63 |

The required external evidence is the complete run, jobs and artifact API JSON,
the full job log, the original archive manifest and canonical base64 of the
original gzip archive. All six raw identities, all 63 member identities/modes,
the actual raw-trace identity and the complete saved statistics must appear in
the later literal actual descriptor. A successful API run and every successful
job step must match the exact source commit, repository, branch and workflow.
The reader verifies all four complete original FILE/PART exports and the final
summary. A pre-export PASS receipt alone is insufficient.

Both reports remain original byte strings. Model/CI source snapshots must match
the fixed original checkout bytes, not a reconstruction from report values.
The original 30 model files and 28 CI inputs are all bound; no original input is
omitted because the numeric oracle only needs a subset. All source/evidence
files are reread at the end with their initial identities and modes.

The wrapper/source schema is
`heptakernel.linux-percpu-counter-fold-source-model-ci.v1` with status
`PASS`; the model schema is
`heptakernel.linux-percpu-counter-fold-source-model.v1` with status
`SOURCE_MODEL_NUMERIC_PASS`. This package does not contain either actual
receipt. It only fixes their already-reviewed source interface.

## Later saved-data invocation and outputs

After real complete evidence and independent review of its exact literal
binding, the sole intended CLI is:

```text
python -I -S -B tools/review_linux_percpu_counter_fold_saved.py \
  --root FIXED_CHECKOUT --evidence SIX_ORIGINAL_FILES --output FRESH_REVIEW
```

The successful new files are `checked-records.jsonl` and `report.json`.
The latter uses
`heptakernel.linux-percpu-counter-fold-saved-data-review.v1` and
`SAVED_DATA_NUMERIC_REVIEW_PASS`. It binds
`original_model_receipt`, `original_CI_receipt`, original source/evidence
inventories, full archive/log identities and newly checked saved-record output.
It does not rewrite original reports, trace bytes or command streams.

The source retains protected BaseException cleanup: remove its own unverified
PASS before secondary inventory or failure writing, preserve partial newly
checked rows, and attempt a separate `failure.json`. Final report readback and
printing are inside that failure closure. No reviewer output can activate a
runtime route. The outer GitHub artifact ZIP is identified by official metadata;
this reader independently decodes and checks the complete inner archive, and
does not claim to have downloaded or hashed the outer ZIP.

There are no original driver/core calls, new HIA parser/model calls, author,
compiler, linker, native, library, provider or guest entries. Live CPU or lock
authority, SMP atomicity and per-CPU/vm_committed_as publication remain false.
Full Linux acceptance remains HOLD. Compilation and machine-level qualification,
if pursued later, require separate evidence.
