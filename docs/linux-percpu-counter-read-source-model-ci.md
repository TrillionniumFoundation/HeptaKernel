# Counter-read ordinary source-model CI: inactive source

This package prepares one invocation of the frozen ordinary bytearray campaign
`07d3ba97b118ee5e5527a475d13b1b05acf84aaa`. The collector is staged as
`.py.in` and the workflow as `.yml.in`. No Python AST or YAML parsing,
fixture enumeration, source-model execution, compiler, linker, native entry,
provider, library, guest, CI run or ref update was performed for this package.
All new actual model, parent-report and run identities remain unknown.

## Exact ancestry and original model

The collector derives from the reviewed add_batch collector
`ada7d1883fdc4fa34d93490bb75a37c48ec4dea9`; the workflow derives from
`5dbf6e9692b3f575780057e323f7cde73c6ede64`. Six complete literal patches
recover every original collector byte, and eight recover every original
workflow byte. The full before/after strings are retained in the relation
file.

Ten complete I/O definitions remain unchanged: need, identity, serialized,
read, safe_path, remove_created, save, inventory, export_plan and
publish_original_bytes. The archive definition changes only its component
schema. The subprocess definition changes only the two invocation-observation
schema names. Its command, timing, process handling, stream preservation and
failure behavior stay unchanged.

The only future child is:

```text
sys.executable -I -S -B ROOT/tools/check_linux_percpu_counter_read_source.py
  --root ROOT --output RUN/model
```

The exact campaign remains 54,095 bytes, SHA256
`03021b72050d691bd4f7da84844527a1aeb13d8b67754c3df35e296e54267afe`.
Its existing original model is
`17640f77dd5ccaeb1a67042ca2006145cf1b286d`, unchanged. The collector
neither imports that model nor repeats its numerical oracle.

The actual independent campaign source review is
`2b34bd54d7144cb796fc7195c0fe3ed2a4e53b5d`, 11,923 bytes, SHA256
`15f7055c2fcb059e402d47d82e49ee95a22fa57ce3ffdb93b10fcc7f9160b386`,
at
`validation/linux-percpu-counter-read-model-source-8180/independent-review.json`.
Before starting the child, the collector checks the exact original review
bytes, schema, STATIC_SOURCE_REVIEW_PASS status, empty blocking findings and
the complete candidate identity. This source-review result is distinct from
an actual model result.

## Exact source and output inventories

The model's 18 unchanged dependencies total 295,242 bytes. Adding the
54,095-byte driver gives 19 model inputs totaling 349,337 bytes. Adding the
11,923-byte campaign peer, the 34,753-byte collector and 4,825-byte workflow
gives 22 CI source inputs totaling 400,838 bytes. Every source is listed in
the catalog, and the workflow path filter equals this full 22-path set.

The original model output is exactly 24 regular files: 19 original source
snapshots, case-inventory.json, cases.jsonl.gz, attempt-ledger.jsonl,
trace-record-index.json and report.json.

| Future successful archive group | Regular files |
| --- | ---: |
| Complete original model output | 24 |
| Complete CI source snapshots | 22 |
| Original child stdout and stderr | 2 |
| Original invocation start and completion records | 2 |
| Parent CI report | 1 |
| **Total** | **51** |

The exact 51 names appear in both catalog and literal relation. All saved
files retain mode 0600. The 50-file pre-report inventory is compared with
the identities initially obtained from the original model artifacts,
source bytes, streams and invocation records. The archive then must equal
that original baseline plus the exact newly serialized parent report.
The complete archive is read back member by member.

All original source snapshots, command streams, invocation receipts and
the raw model report are checked again. The original model report is
preserved as bytes and is never reconstructed from parsed fields.

## Model report and numeric scope

The expected child report schema is
`heptakernel.linux-percpu-counter-read-source-model.v1`, with
SOURCE_MODEL_NUMERIC_PASS only when the unchanged driver completes its own
checks. The future parent schema is
`heptakernel.linux-percpu-counter-read-source-model-ci.v1`.

The collector reads the actual ordinary count from the original report
and requires a positive integer at most 3,000. It checks exactly six
pre-entry alias refusals separately from HIA returns. Parser calls,
source identities, complete artifact inventory, trace readback, raw trace
identity and the ordered attempt ledger are also bound to the original
report. The original source's expected parser structure is four functions,
16 blocks, 71 statements, four local calls and no imports.

The written campaign recipe has a static cardinality of 1,080 ordinary
cases plus six pre-entry aliases. This package does not enumerate that
recipe or claim those as observed returns. No successful model report
exists in this package. The collector uses the actual original report
count rather than inserting the static estimate.

The two HIA exports project already captured 64-bit count patterns.
Identity preserves every bit, including negative values used by UP
read_positive. The separate SMP-positive export returns zero for a
negative signed64 pattern. The frozen driver supplies the independent
signed oracle and complete guarded input/output transcript. This CI
wrapper only checks the resulting report and byte custody.

The report must preserve false qualifications for real READ_ONCE or
atomic reads, the actual counter producer, configuration authority,
caller/export selection, CPU/SMP/lock/IRQ/migration authority, live
counter update and publication. Full Linux acceptance remains HOLD.
The old add_batch driver is one fixed lineage input; it is read and
copied, never imported or executed by this collector.

## Original limits and execution boundary

Python remains the 3.12 family with -I -S -B. The child environment is
PATH empty, LC_ALL=C and PYTHONHASHSEED=0. There is one Popen site, no
retry, a 2,400-second child timeout and a 45-minute job timeout.

The unchanged original model retains its 3,000-case limit, 2,000,000-step
limit, depth limit 32, 64 MiB raw trace bound and 65,536-byte row bound.
The collector retains the original archive bounds of 96 regular files,
64 MiB per member and 128 MiB aggregate member payload. The total encoded
log export stays capped at 24 MiB. No gate, profile, effect mask,
compiler lock, alias rule or original validator is changed.

The workflow remains restricted to push events on
codex/hia-shared-vm-8180 in TrillionniumFoundation/HeptaKernel.
The original contents:read permission, pinned actions, no cancellation,
before/after tracked-HEAD checks and same-verified-byte launcher remain.
There is no dispatch, schedule, main-branch activation or reference
operation in this package.

## Full export and failure preservation

The complete raw log exports remain:

- evidence.tar.gz
- archive-manifest.json
- run/report.json
- run/model/report.json

Their markers are HEPTAKERNEL_PERCPU_COUNTER_READ_MODEL_FILE_V1 and
HEPTAKERNEL_PERCPU_COUNTER_READ_MODEL_PART_V1. Parts are at most 4,096
base64 characters. The complete aggregate is checked before any marker
is printed; no new gzip or log-size success is predicted.

The future archive schema is
`heptakernel.linux-percpu-counter-read-model-ci-archive.v1`.
The original progress reader uses an observed open-descriptor prefix,
so subsequent appends do not create the previously resolved size/read
race. Final complete-file checks remain mandatory.

The existing protected BaseException cleanup, original child-failure
preservation, partial inventories and complete raw streams remain.
An unverified parent PASS receipt is removed before secondary failure
handling. The workflow preserves the entire output directory with
if:always(), including failures, using the original pinned artifact action.
A child PASS or a pre-export receipt inside a retained archive cannot
promote a later failed parent run. Actual overall success still requires
the full final export and a successful GitHub run.

Independent review and root activation of these exact staged files are
separate steps. This package changes no original HIA source, model,
runtime route or active workflow and contains no new execution result.
