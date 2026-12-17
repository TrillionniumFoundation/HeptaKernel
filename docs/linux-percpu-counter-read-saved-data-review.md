# Saved-data review for per-CPU count read projections

## Current state

This package contains an **inactive source-only reviewer**. It has not been
parsed as Python, imported, run, or used to enumerate fixtures. No HIA source,
original source model, compiler, linker, native library, provider, guest or CI
was executed while preparing it. Its exact source identity is:

- Path: `tools/review_linux_percpu_counter_read_saved.py.in`
- Git blob: `ba4488807ef189417b5698b6d647bd163760b265`
- Bytes: 72715
- SHA256: `6ecf64953b02a299cfe8dcb9de54029276d3e4bf71ac7f3361e697c1cdf6fd3d`

The original component is `src/linux_percpu_counter_read.hepta`, Git
`194197f3b1a5be924c018c2ea7ea2894670f3e2c`. Its source, ABI, original 17640
model, model driver 07d3 and reviewed CI runner 0f7 / workflow e041 remain unchanged.
The reader's literal `ACTUAL_PINS = None` stops before original-file reads,
archive decoding, fixture arithmetic or output creation. There is no actual
model receipt, run, saved-data review or numerical PASS in this package.

## What a later bound reader would check

The reader takes `--root`, `--evidence` and `--output`. This is an interface
description, not an invocation request. A separately reviewed source revision
must supply the exact actual descriptor. That descriptor binds one completed
successful official run, its single successful job and artifact, six original
evidence files, the whole inner gzip and every original archive member.

The six raw inputs are `api-run.json`, `api-jobs.json`,
`api-artifacts.json`, `job.log`, `archive-manifest.json` and
`evidence.tar.gz.b64`. Their original byte identities are checked before use
and the same byte buffers and original modes are checked again at completion.
The outer Actions ZIP is identified through its official API metadata; this
reader does not download or claim to independently hash that outer ZIP.

The existing log parser, including its BOM decoding and timestamp handling, is
unchanged. It recovers all four complete exported files and requires their raw
identities and ordered parts to match. The original reports extracted from the
log must equal the original archive members byte for byte. No old report,
JSONL row, evidence file or input snapshot is rewritten.

| Original material | Exact source-derived count |
|---|---:|
| Model inputs:18 dependencies and driver 07d3 | 19 |
| CI sources:model inputs, model peer, runner and workflow | 22 |
| Model files:19 input snapshots and5 output records | 24 |
| Original streams | 2 |
| Original invocation observations | 2 |
| CI parent report | 1 |
| Complete original CI archive | 51 |
| Reader-retained source/evidence paths:22+6+own source | 29 |
| New successful saved-review files | 2 |

The51-member archive contains24 model files,22 CI input snapshots, two streams,
two invocation observations and one parent receipt. The full path set is in
the catalog and binding plan. It is derived from source, not evidence that any
run has already produced the archive. Each expected member has the original
mode0600. All input and output identity checks include complete byte lengths,
SHA256 and Git blob identity.

The future successful outputs are `checked-records.jsonl` and `report.json`.
A failure may preserve `failure.json` and the partial new check transcript.
Those are new observations; they never replace original evidence.

## Independent numerical relation

Both public exports require an 8-byte read-only captured count and a separate
8-byte mutable output. Any other shape returns component status 1 with no
payload access and preserves the complete output. Success returns private
status 0, reads all eight input bytes, then writes all eight output bytes.

For a captured unsigned bit pattern (b), the independent numerical oracle
first interprets the signed value as (b) when the sign bit is clear, or
(b-2^{64}) when it is set. It then computes:

| Export | Signed numerical projection | Output encoding |
|---|---|---|
| `native_linux_percpu_counter_read_snapshot` | Preserve the signed count | Modulo (2^{64}), little endian |
| `native_linux_percpu_counter_read_positive_smp_snapshot` | `max(signed_count,0)` | Modulo (2^{64}), little endian |

The identity export also represents the UP-positive numerical rule. A negative
UP count must remain unchanged. Only the separately selected SMP-positive
projection clamps a negative count. The saved reader does not authenticate
`CONFIG_SMP`, the export selected by a caller, a count producer, a live CPU or
an atomic capture. S64_MIN is copied or compared; no addition, negation or
absolute-value evaluation is required.

Every ordinary record must contain the complete input and output allocations
before and after the source-model call, including both 32-byte guards. The
reader reconstructs those full allocations independently, checks unchanged
read-only bytes and guards, and derives the expected access SHA256 from all
eight input reads followed by all eight output writes. Shape refusals have an
empty access journal. The review concerns a saved transcript, not a new
physical-access observation.

## Fixed source receipt equations

The reader compares the saved original function, block, operation, branch,
byte-access and depth counters with fixed equations. It never parses HIA,
dispatches instructions or imports the original model. The unchanged17640
bookkeeping is (F+2B+O), where (F) is function entries, (B) is entered
blocks and (O) is body statements. Each block contributes its entry tick and
terminator tick.

| Saved path | F | B | O | Steps | Depth | Reads / writes |
|---|---:|---:|---:|---:|---:|---|
| Shape refusal | 1 | 2 | 8 | 13 | 1 | 0 / 0 |
| Identity | 3 | 40 | 203 | 286 | 2 | 8 / 8 |
| SMP nonnegative | 3 | 41 | 206 | 291 | 2 | 8 / 8 |
| SMP negative | 3 | 42 | 207 | 294 | 2 | 8 / 8 |

The unchanged word reader contributes 139 steps, and the unchanged word writer
contributes 131. Both have 19 entered blocks. Complete per-op and per-branch
maps are checked, not only the total. An alias refusal has zero function
entries, steps, blocks, operations and byte accesses. Three alias geometries
are retained for each export: same start, one-byte tail overlap and one-byte
head overlap. All six are pre-entry contract refusals, not HIA return values.

The original 2,000,000 step limit and 32-level call depth limit remain exact.
These equations are finite source-observation bookkeeping. They are not a new
language validator, a compiler proof or a complete machine-semantics proof.

## Fixture and ledger preservation

The ordinary fixture recipe is copied from the exact 07d3
`enumerate_cases` definition using only five documented textual substitutions:
function name, `require`→`need`, `pack_words`→`words_bytes`,
`U64`→`MASK` and `SIGN64`→`SIGN`. Reversing those substitutions restores the
entire original function text. The complete loop order and shared RNG state
are preserved. The modulo encoding used by `words_bytes` equals the original
masked little-endian encoding for these integer bit patterns.

Source cardinality, without enumeration, gives 485 valid-shape and 55
shape-refusal cases per export: 1080 ordinary cases plus six pre-entry aliases.
There would be 1086 attempt records and 2172 start/return/refusal ledger rows.
These are planned counts only. The reader obtains actual counts from the
future pinned original report and verifies them against the complete recipe
and saved rows. It does not substitute these planned values for a receipt.

The complete original row index, decompressed gzip length/SHA256, every raw
JSONL row identity, original case inventory, all aggregate counters and the
full ordered ledger are compared. The new check transcript points back to
each original raw row; it does not synthesize a historical model result.

## Derivation, inputs and limits

The immediate baseline is the unmodified fold reader
`6b79c345ba573f11ceb37767ae4edf1724fc34e6`. Sixteen complete before/after
literal patches restore that entire 72840-byte source exactly in reverse.
Twenty-two complete generic definitions remain byte-identical to 6b79 and
also to the earlier b225 and 8dd readers. They include bounded original-file
I/O, hash identities, JSON handling, guards, access hashing, canonical base64,
the original log decoder and failure-aware writes.

The catalog lists 28 complete fixed source/reference files totaling 684079
bytes. Runtime source closure remains 22 original CI files; the six additional
files are frozen derivation and review references, not code loaded by this
reader. The model source root review 17a and CI peer 9d9 are retained as source
provenance. No project source is dynamically imported, extracted or executed.

The old limits remain 3000 ordinary cases,64MiB decompressed trace,
65536 bytes per row,128MiB per evidence file and160MiB uncompressed tar.
The original CI still has a 96-member cap, 64MiB member cap,128MiB payload cap,
24MiB complete base64 log cap,2400-second child and45-minute job limit. This
51-member reader changes no compiler, interpreter, validator, profile, lock,
alias rule or size limit.

The pending binding plan describes exact future keys and paths but leaves
all actual IDs, counts and raw statistics unknown. A later actual-only
revision must preserve all function bodies and record its full literal
inverse. The unbound original remains historical evidence.

## Failure and qualification boundaries

The original `BaseException` failure closure is retained. A new unverified
PASS report is removed before secondary failure I/O. All owned partial-file
cleanup errors are recorded, and the final whole report read and summary
print stay inside that same closure. The saved original source/model reports
and any official failed run are never relabeled as a successful invocation.

A future success would establish only agreement of the frozen finite
ordinary-bytearray transcript with the independent count projection and
custody checks. It would not establish original compiler behavior, actual
atomic `READ_ONCE`, live CPU or count ownership, correct configuration
selection, SMP/lock/IRQ/migration authority, counter update/publication, task
or MM lifetime, or complete Linux acceptance. All such fields remain false,
and `full_linux_acceptance` remains `HOLD`.
