# Original native PMM and user-memory-claim cohorts on runtime102

This adapter runs both complete original ordinary-host native mains and binds
their unchanged objects to the actual fault-controls runtime102 image. It also
replays every retained coordinator, pool, claim and allocator-lifetime record
through isolated copies of the original observer functions and independent
models. It does not supply a 102-object report to the original 101-object
verifier.

The corresponding execution and archive receipts are retained in
`validation/runtime102-native-pmm-20261227/`. The producer and independent
readback use the retained fault-controls candidate whose image SHA256 begins
`11bcfd4b7e90` and whose build-report SHA256 begins `8bec5cefee81`.

## Actual execution

The original `test-native-disk-init-pmm` and
`test-native-disk-init-user-memory-claim` mains execute concurrently in separate
processes through the unchanged original `frozen-open` consumer wrapper. Each
wrapper admits and rereads the original complete runtime101, checks that its
verifier functions and input selection remain unchanged, and retains its own
process-selection receipt. The original Make recipes are checked byte for
byte; this campaign does not invoke Make.

| Original cohort | Initialization / coordinator calls | Claim calls | Allocator lifetime calls | Total actual native calls |
| --- | ---: | ---: | ---: | ---: |
| PMM | 222 | 0 | 218 | 440 |
| User-memory claim | 82 | 281 | 86 | 449 |
| Total | 304 | 281 | 304 | 889 |

The PMM catalog contains 132 original base fixtures. Its 90 accepted base
fixtures each receive the original already-published refusal check, yielding
222 coordinator calls: 90 accepted and 132 refused. Eight original lifetime
fixtures exercise querying, differently aligned allocations, release, reuse
and retained module ownership.

The claim catalog initializes 82 pools and executes 281 claim calls: 73
accepted and 208 refused. It retains the original capacity, repeated
publication, stale metadata, malformed-root and admission cases, together with
eight lifetime fixtures. The six claimed user pages must remain occupied and
must not be released or reallocated by those lifetime calls.

All 889 calls execute the actual retained HIA native libraries on owned host
buffers. There are **zero new HIA compiler executions, zero linker executions
and zero guest executions** in this cohort. These calls do not add boots to the
separate PMM10 or baseline guest matrices.

## Whole-object and source attribution

The three-object PMM graph consists of the coordinator, firmware/module
discovery provider and page allocator. The four-object claim graph must have
those same three objects as its exact ordered prefix, followed by the claim
owner. Its full graph must equal the retained runtime's `native.pmm_graph`.

The adapter checks both original component builders, their complete object
bytes and linked libraries. Every object is then matched unambiguously to an
already verified whole object in both runtime102 ELF forms. The three- and
four-object memberships refer to **four distinct owners**, not seven new
kernel objects. No object is recompiled or replaced by this campaign.

| Original source | Pinned SHA256 |
| --- | --- |
| `tests/test_disk_init_pmm.py` | `8b4bc7be3324ffedf81b83c8a65fc0b0f293a5c75d7c4a67843d306211c52843` |
| `tests/test_disk_init_user_memory_claim.py` | `5e0d9df2558b05113de1fbfc17fc0ae83ee5c7207b5c8e5244b6e5e5de3da2f2` |

The originals, their transitive local Python dependencies, their model and
build-support inputs, the wrapper, and the new adapter/reader are all bound by
receipts and retained snapshots. The complete candidate verifier and original
baseline verifier remain in their own source trees. Historical reports are
never reshaped into another schema or object count.

## Saved observation replay

`tools/disk_init_fault_controls_native_pmm_trace.py` extracts every original
top-level observer function except `main`, plus the complete original trace
loop and final measurement block. The complete file identities are pinned;
function bytes and extracted fragments are hashed; AST equality checks that
the original loop and measurement statements are unchanged. The generated
functions and derivation contracts are retained as artifacts.

The saved reader runs those functions in a fresh module namespace. A pure byte
buffer transport supplies the recorded postimages. The unchanged independent
models and assertions judge the values, requests, statuses, publication
receipts, allocator transitions and complete original catalog order. Each
newly reconstructed record must match the entire retained JSON record with
strict scalar types. Missing, repeated, reordered or extra records are refused.

This is observation replay. The transport neither dereferences the saved host
addresses nor invokes a native function. It does not assign new functions to
an original module or replace an original verifier. The real native execution
credit comes only from the two original process executions and their original
wrapper receipts.

### Preserved comparison boundaries

The original traces do not contain every byte inspected by the live original
programs. The new reader exposes those limits explicitly.

| Observation | Original live main | New saved replay |
| --- | --- | --- |
| Full coordinator / pool / claim root bodies | Compared by original independent models | Retained before/after bytes replayed |
| Allocator request stimulus | Checked against original operation sequence | Saved 32-byte request replayed |
| Allocator request after the call | Compared with the request by the live main | Not saved; no new postimage credit |
| Allocator 24-byte reply and full 4,096-byte metadata | Compared by the original allocator model | Every retained reply and metadata transition replayed |
| Claim lifetime pool and private work | Compared unchanged by the live main | Saved in each lifetime record and replayed |
| PMM lifetime boot and private-work postimages | Compared unchanged by the live main | Not saved for each lifetime call; no new postimage credit |
| The 32-byte prefix and suffix canaries | Checked by every original live buffer read | No canary bytes saved; zero saved-canary credit |
| PMM refusal scratch allowed by the original oracle | Excluded from exact comparison | The same permitted regions remain excluded |

The original PMM report records 7,983,200 whole-root comparison bytes and 27,496
additional partial-work comparison bytes. It excludes 58,520 permitted refusal
scratch bytes. The original claim report records 13,128,496 comparison bytes and
excludes no scratch bytes. These are retained **original live comparison
counters**, not a claim that every byte counted by a live check was captured
for independent replay. In particular, neither absent guard bytes nor absent
request postimages receive fresh replay credit.

## Refusal controls

Thirteen source-level tests exercise the saved reader with explicitly
synthetic, model-generated data. They perform no native execution. They cover
source drift, unchanged original module globals, complete root corruption,
lifetime requests/replies/metadata, held-page and claim-root corruption,
missing/repeated/reordered records, changed labels/status types, root geometry,
guarded allocation overlap, the original allowed-scratch boundary, complete
capacity-refusal preservation, original catalog/recipe presence and strict
JSON scalar types.

These controls preserve the difference between an allowed scratch change and
an unauthorized publication or metadata change. They also preserve the
original complete native refusal and lifecycle catalogs rather than replacing
them with the synthetic test fixtures.

## Reproduction

Run the source controls from the repository:

```sh
python3 -B tests/test_disk_init_fault_controls_native_pmm.py
```

On the retained host, use an owned temporary directory outside the existing
build and source roots. The original runtime101 and actual runtime102 trees,
component objects/libraries, compiler identities and verifier dependencies
must remain available at their recorded paths. A missing or changed dependency
causes refusal.

```sh
TMPDIR=/home/qq/owned-pmm-temp python3 -I -S -B \
  tests/test_host_disk_init_fault_controls_native_pmm.py \
  --runtime-report /absolute/path/to/fault-controls-runtime102/report.json \
  --output /absolute/path/to/new-native-pmm-output
```

Run independent saved readback in a fresh process:

```sh
TMPDIR=/home/qq/owned-pmm-replay-temp python3 -I -S -B \
  tests/test_host_disk_init_fault_controls_native_pmm.py \
  --verify-report /absolute/path/to/new-native-pmm-output/report.json
```

The archive retains the complete original outputs and compressed JSONL traces,
all input snapshots, generated observer functions/contracts, exact process
logs, the executing adapter sources, copied retained native objects/libraries,
and the candidate/baseline image and build-report bytes. The archive manifest
binds every member's size, SHA256 and mode. The full external compiler and
baseline dependency trees remain external; the archive does not silently
relocate or rewrite their historical receipts.

## Remaining scope

`runtime_qualified`, whole-consumer-matrix qualification, default-profile
promotion, general memory management, SMP/concurrent allocation and physical
reclamation remain false. `full_linux_acceptance` remains `HOLD`. No physical
page contents are accessed by this ordinary-host campaign. There are no new
guest executions, hardware observations, scheduler claims or physical frame
releases. The result is specific to the retained fault-controls runtime102
image and does not automatically qualify a later 103- or 104-object image.
