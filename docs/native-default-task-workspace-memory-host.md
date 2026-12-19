# Ordinary workspace-memory behavior contract

The host harness qualifies the fixed workspace RAM admission component using
fully allocated ordinary buffers. Its two callable entries are the original
admission and complete-record-check exports. Every numerical physical address
remains packet data. The harness does not map, allocate, zero or lease the
proposed physical workspace.

The source consists of `tests/default_task_workspace_memory_oracle.py`,
`tests/default_task_workspace_memory_cases.py`, and
`tests/test_default_task_workspace_memory.py`. The independent byte model uses
sorted RAM intervals and reservation interval comparisons. Its only inherited
model dependency is the already pinned pure pool-pair boot-record predicate.
No HIA interpreter, native loader or physical operation is imported by the
model or case generator.

## Exact native prerequisites

Before loading any subject, the harness requires the existing strict workspace
builder to verify its complete report, both original provider references, all
three complete objects, all four exports, six ABI records, two relocations and
the capacity-24 prelink gate. Complete-object SHA-256 values are fixed in the
harness from the previously qualified graph; none is learned from a tested
object. Every export keeps the fixed 65,536-byte standalone stack capacity,
factor three, one call return and 4,096-byte reserve. The current maximum
policy use is 35,152 bytes.

The original E820 and reservation providers remain complete and unchanged.
The loader uses an immutable sealed copy, binds every export to its actual
loaded address, and compares every loaded text byte with the admitted library
before and after every call. Only the two workspace entries are called directly.
Original provider paths in diagnostics are model-derived, never separately
observed provider invocation counts.

## Designed cases and observation requirements

The frozen design contains 43,772 entries: 1,348 admission calls and 42,424
complete-record checks. Design counts alone grant no execution credit.

The cases independently perturb every one of the 24,576 record bytes and every
one of the 16,384 current boot bytes. The former distinguishes selected-header
rejection, complete snapshot freshness and later full-record recomputation;
the latter preserves the original boot predicate's refusal priority. The
campaign also covers every canonical count from 1 to 128, every module count
from 0 to 64, malformed values in every possible map/module row, and a RAM gap
and module overlap in each of the 258 proposed reservation pages, including
both adjacent guard pages.

Other cases retain original E820-before-reservation refusal order, full-u64
header/range values, full-u32 type and attribute fields, exact shape rejection,
all allocation tails, and varied initial output patterns. The original
providers cannot produce a high-bit u32 return or a malformed successful reply
under these admitted packets; no replacement provider or changed machine code
is used to manufacture such coverage.

Retained histories require the same actual record and scratch addresses across
calls without resetting prior bytes. They include an early rejected admission
that preserves an older READY record and a later provider refusal that replaces
the private record with its actual partial result. Read-only roots, dormant
roots, complete payloads, tails and both 64-byte guards are observed before and
after each call. All simultaneously live allocation intervals must be disjoint.
Every lifetime ends only after its complete argument and dormant-root readback;
retired identities cannot be reused. A new identity may occupy an address only
after the previous allocation at that address has retired.

## Separate preparation, execution and replay

Preparation creates only a model inventory and source snapshot:

```sh
python3 -I -S -B tests/test_default_task_workspace_memory.py \
  --prepare-only --output /absolute/fresh-workspace-prepared
```

Execution requires that complete prepared inventory and a strict native report:

```sh
python3 -I -S -B tests/test_default_task_workspace_memory.py \
  --native-report /absolute/workspace-native/report.json \
  --prepared /absolute/fresh-workspace-prepared \
  --output /absolute/fresh-workspace-host
python3 -I -S -B tests/test_default_task_workspace_memory.py \
  --replay-only --output /absolute/fresh-workspace-host
```

The attempt record is flushed before subject entry. Return records and complete
raw before/after buffers are retained before validation; partial failures keep
their known attempted/returned boundary. The execution process replays all
saved journals before granting host qualification. The separate replay command
rereads the report, full prepared inventory, source copies, native report,
objects, complete journals and every output-file identity. It loads no subject
and makes no additional subject calls.

No successful result grants physical RAM ownership, a mapping, a workspace
lease, a live VM commit, a task switch or a syscall completion. Original boot
provenance, current-task identity, IRQ/fault exclusion, actual mappings and
physical zero-before-retain remain obligations of a later runtime connection.
Guest execution and runtime qualification remain zero/false, and full Linux
acceptance remains HOLD.
