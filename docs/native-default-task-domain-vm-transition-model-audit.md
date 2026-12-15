# Pure transition-model audit

## Status and fixed inputs

This is an **unexecuted, source-only audit tool**. Its author review is a
self-review, not an independent run or a native qualification. The tool is
derived from the actual request-model auditor at
743e0b416a26da1823256acf2aef79b146ce9bee, whose full source SHA-256 is
5d66f65f4b26903767d7fe02663a17f67be0adb070e56121f6da396a01afdf3d.
Eight complete utility definitions remain byte-for-byte unchanged; the
transition shapes, lifecycle ledger, payload readback and replay are explicit
new source described in the author report.

The fixed model package is
bc618a94e5ef98d178ba30a1626170222ae20324, using transition production identities
from f37cafd2a0efbf45219bdc00e879b46dbe684adc. The committed
validation/vm-transition-model-auditor-author/source-pins.json contains
27 exact byte/SHA-256/Git-blob identities: all twelve pure model files,
transition source/ABI and two documents, request/state/paging/owner source and
ABI files, and the original PMM-pages, map and shadow HIA sources.
The external pin list must equal the embedded list completely.

Only the twelve fixed model modules and their enumerated standard-library
imports may be imported. The other fifteen files are read as bytes. The
native PMM adapter, builders, host runners and HIA programs are never imported
or executed. This audit does not independently establish equivalence between
the Python model and HIA; that remains a separate source-review and native
validation question.

## Invocation after review

Use an exclusive new attempt directory and retain the surrounding command,
stdout, stderr and actual process exit status:

~~~sh
python3 -I -S -B tools/audit_default_task_domain_vm_transition_model.py \
  --root /absolute/checkout \
  --pins /absolute/checkout/validation/vm-transition-model-auditor-author/source-pins.json \
  --output /absolute/new-attempt-directory
~~~

All three arguments are required. The tool rejects optimized Python and checks
the isolated/no-site/no-bytecode flags. It writes snapshots and reports only
under the new output directory. It neither changes source files nor creates
Git refs. The report schema is
heptakernel.domain-vm-transition-model-audit.v1.

The only successful terminal status is **MODEL_ONLY_PASS**. This means the
fixed pure model and authored case stream completed their self-consistency,
lifetime and saved-byte checks. It gives no HIA, compiler, guest, physical-page,
zeroing, publication, commit, syscall, hardware, host-guard or runtime credit.

## Designed inventory, pending execution

| Inventory | Required design |
| --- | ---: |
| Rows / explicit auditor predictions | 6,136 |
| Prepare / validate | 1,444 / 4,692 |
| Categories | 26 |
| Root arguments | 18,408 |
| New root IDs / reused arguments | 14,100 / 4,308 |
| Lifetimes | 4,684 |
| Maximum simultaneous logical roots | 5 |
| Maximum simultaneous logical payload bytes | 1,294,672 |
| Lifetimes retiring dormant nonargument roots | 32 |
| Dormant roots retired | 48 |
| Complete journal events on success | 12,272 |

The required return distribution is 2,520 zero, 198 negative 22, 2,952 negative 5,
420 negative 11, 14 negative 38, 24 negative 95, and 8 negative 75, encoded as full
unsigned 64-bit values. These are source design assertions until an actual run
completes. The original case source checks its own semantic relations,
including the complete 64-row metadata chain and all shadow words.

The auditor traverses CaseStream exactly once. It records each attempted
next, the yielded-row count and each explicit predict attempt/return
separately. CaseStream itself invokes the pure model during generation and
some predictions invoke nested pure models. Those internal counts remain
unknown in the report. They are not included in the 6,136 explicit auditor
predictions or represented as independently observed provider calls.

## Complete bytes and retained identities

Before each explicit prediction, the paired journal preserves the complete
three input buffers and every previously live root. Declared lengths must
fit actual Python byte buffers, including every allocation tail. A reused
ID must have exactly the previous complete after-bytes. The auditor never
resets a reused root to a newly predicted value.

Each newly issued ID receives a monotonically increasing creation ordinal.
The ledger permanently remembers issued and retired IDs. Closing a lifetime
must retire its entire live set; a retired ID cannot reappear. This verifies
logical identities and bytes, not native addresses or physical ownership.

After a prediction returns, the tool stores its complete output buffers,
full-u64 result and model information before checking the relation. It then
rereads the complete live snapshot, including dormant roots absent from the
current three arguments, before applying release_after. Thus the 48
nonargument roots are preserved and checked, not silently dropped. Release
means only removing Python audit live-state data; it never authorizes HIA
resource reclamation or a transaction commit.

The live ledger is bounded to the designed five roots and payload extent.
Historical payload bytes are compressed to disk by content identity, not
cached in an all-row or all-root in-memory collection. Permanent identity,
name and payload-file descriptors still grow with the campaign. Model
fixtures and transient buffers also use memory; the logical payload bound
is not an RSS bound or a guarantee against resource exhaustion.

## Readback and failure preservation

Each unique complete payload has a zlib file and complete raw/compressed
byte count, SHA-256 and Git-blob hash. Every put is decompressed and compared
with the original complete bytes, including duplicate keys. Final readback
reloads the canonical payload inventory from disk, checks every file and
strict compressed-stream EOF, and rejects extra or missing files.

The saved journal replay receives no model or CaseStream object. It reads
all paired events to EOF, reconstructs all full buffers, verifies exact
prior-after continuity, ordinals, lifetime closures, shape/read-only/tail
relations, complete dormant retirement and the entire inventory. Replay
performs zero new predictions and zero new case iterations.

The output retains the seed, all 27 input snapshots, the auditor and pin
file, authored design, paired journal, compressed payloads and inventory,
root/lifetime identity inventories, report and a complete artifact manifest
with byte hashes and modes. The manifest excludes itself and the changing
root report to avoid recursive identities; both remain separate retained
files. Sources, auditor, pins, seed and journal are fully reread before PASS.

Caught failures retain the original traceback, failed phase, partial actual
counts, last returned row and available payload/artifact inventory. An
uncatchable termination can leave the last durable progress report and a
partial journal. Preserve all files and the external exit status; do not
infer a termination cause or overwrite that attempt. No retries or alternate
campaigns are started by the tool.
