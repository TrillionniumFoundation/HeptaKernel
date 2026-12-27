# Original cold boot-memory cohort on runtime102

This batch executes the unchanged original boot-memory main by its direct
cold-build recipe, independently qualifies the saved observations, and binds
all four fresh production objects to their same roles in actual runtime102.
Receipts are in `validation/runtime102-boot-memory-20261227/`.

## Original execution

The original `tests/test_disk_boot_memory.py` is pinned to SHA256
`b72fb54304713233d27af44c9a31b3c11140e67b131540f1ad2eb500d5cc1792`.
Its target `test-native-disk-boot-memory` performs a direct cold build,
takes no runtime report and uses no runtime consumer wrapper. This batch
checks the original Make recipe and directly executes its original main.

| Operation | Actual count |
| --- | ---: |
| Accepted base calls | 23 |
| Refused base calls | 59 |
| Already-published receipt refusals | 23 |
| Original main native calls | 105 |
| Separate native prelink-gate call | 1 |
| HIA compiler executions | 9 |
| Ordinary linker executions | 2 |
| Guest executions | 0 |

All 82 base fixtures and each accepted fixture's original receipt-reuse check
remain present. The original main completed in 5.824 seconds under durable
job `1a2b75b3860-d253-3d70c`.

The memory owner and mmap, E820 and reservation providers each compile twice.
The prelink gate accounts for the ninth compiler execution and its own
native call. The gate and the four-object graph account for two links.
The complete fresh object bytes equal the retained memory graph in order.
That graph must be the first four objects of the retained boot graph.
Every object is bound to both verified runtime102 ELF forms. The complete
fresh linked library, prelink receipt and closure equal the retained component.

## Preserved host flag and outer scope

The original report's `runtime_qualified: true` is preserved. It is the
original host-component flag, not whole-runtime qualification. The new
report explicitly records `original_host_component_runtime_qualified: true`
and its own `runtime_qualified: false`.

The new adapter sources were frozen after the original direct execution.
This ordering is enforced and reported. The adapter adds no native, compiler,
linker or guest calls, and never rewrites the original main or report.
Actual firmware/loader provenance, SMP and physical reclamation remain
unqualified; `full_linux_acceptance` remains `HOLD`.

## Complete root and guard replay

The reader pins the complete original source and preserves its functions,
root observer and entire ordered trace loop by source identity and AST
comparison. Generated original functions and derivation contracts are saved.
Only saved byte transport is supplied to a fresh module; original globals
and verifiers are unchanged, and saved addresses are not dereferenced.

It checks exact argument words, allocation extents and nonoverlap, complete
root records and all original model assertions. This original trace includes
actual 32-byte prefix/suffix guards both before and after the native calls.
All **20,160 guard preimage bytes and 20,160 guard postimage bytes** are
independently reread across 105 records.

| Original boundary | Saved qualification |
| --- | --- |
| Root preimages and native arguments | Exact bytes and saved address/length geometry |
| Prefix/suffix guards | Complete saved preimages and postimages |
| Successful receipt and canonical copies | Original exact value oracle |
| Already-published receipt | All 23 original reuse refusals |
| Permitted refusal scratch | Original comparison exclusions retained |
| Optional loader-string nonce | Recovered from saved input with original grammar and single-use constraint |
| Loaded process text | Original live metadata retained; no dead-process memory reread |

The saved decoder bounds the metadata count before allocating a canonical
copy. This adds a decoder bound without inventing a value oracle for scratch.
An import-only subprocess derives the exact original dynamic source
inventory without running the original main or a native owner. The reader
also checks source snapshots, compiler qualifications, every repeated
compiler stdout/stderr, ABI/object/gate artifacts, linked text, command and
environment, execution ordering and full artifact census.

Eleven synthetic reader controls passed locally and on the retained host.
They cover the complete catalog, every guard region, root/receipt changes,
argument types/geometry, labels, truncation, source/global preservation,
nonce grammar, metadata bounds and original allowed scratch.

## Independent replay and complete remote archive

The first qualification passed in 201.062 seconds under job
`1a2b7608315-d253-3d795`. A separate fresh process reread all 105 records
and 23 receipt-reuse controls in 182.688 seconds. It performed one import-only
inventory process and zero new native/compiler/linker/guest calls.
Replay/archive job: `1a2b7681c2b-d253-3d843`.

- Archive: `/home/qq/hka51f-boot-memory-evidence-r1/boot-memory-producer-r1.tar.xz`
- Size: 2,418,636 bytes
- SHA256: `0b8ce9db6c2cc2621a317586059f207ccf4e77710bbe6c1a628ce0ffc2dda8d3`
- Members: 787 regular files; 42,745,797 total member bytes including manifest

The complete cold build and root trace, original execution, adapter outputs,
source snapshots, replay logs, four executing sources, selected old objects
and library, and both runtime images/build reports are retained. The
packager reopened the archive and checked every member's size, SHA256 and
mode. External compiler and baseline trees remain external.

The complete archive is now published as
[`boot-memory-producer-r1.tar.xz`](../validation/runtime102-boot-memory-20261227/raw/boot-memory-producer-r1.tar.xz).
The original source-publication summary retains its historical pending marker.
The added transfer, archive verification and independent root verification
receipts resolve that marker. Root streamed all 787 members, checked each
size, mode and SHA-256, and matched all four executing sources byte for byte.
The exact remote compact receipt is published as `remote-compact.json`.
The archive still uses the external dependency trees documented below.

## Reproduction

Run `python3 -B tests/test_disk_init_fault_controls_boot_memory.py` for the
reader controls. With an owned TMPDIR and the unchanged retained host trees:

```sh
TMPDIR=/home/qq/owned-boot-memory-temp python3 -I -S -B tests/test_host_disk_init_fault_controls_boot_memory.py --runtime-report /absolute/runtime102/report.json --original-report /absolute/original-boot-memory/report.json --execution-report /absolute/original-execution/execution.json --output /absolute/new-qualification
TMPDIR=/home/qq/owned-boot-memory-replay-temp python3 -I -S -B tests/test_host_disk_init_fault_controls_boot_memory.py --verify-report /absolute/new-qualification/report.json
```

Missing or changed historical dependencies cause refusal. This is an
ordinary-host qualification of four retained runtime102 memory objects.
It does not establish actual firmware provenance, physical frame release,
SMP safety, later runtime image qualification or full Linux acceptance.
