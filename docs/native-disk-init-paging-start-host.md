# Paging-start coordinator: complete host qualification

The HIA paging-start caller owns the wrapping invocation counter, exact view
construction and zero-extended provider status. It invokes the unchanged
native_disk_init_user_paging implementation, whose ordinary native code
constructs page-table bytes. The earlier phase-2 publication and subsequent
CR3 reload remain outside this coordinator.

The authored campaign passed at source ade4a88994329d67cfa590b4397501e364fc8934 in the complete
2026-12-14 runtime job recorded below. The tests require the exact compiled
component report. Its host observations remain separate from guest mappings
and physical ownership evidence.

## Roots and order

| Public root | Exact bytes | Existing runtime storage |
| --- | ---: | --- |
| startup | 184,240 | Half-open interval from boot_request to boot_stack |
| receipt | 32 | Existing paging_receipt |

Both lengths are checked before any write or provider call. A wrong shape
returns the full u64 representation of -22 and preserves both roots.

For an admitted call, the u64 word at startup offset 272 increments modulo
2^64. The prior status word at offset 280 remains visible while the provider
runs. The provider receives these six scalar argument words:

| Provider view | Access | Base | Bytes |
| --- | --- | ---: | ---: |
| request | Read only | startup + 57,264 | 320 |
| tables | Mutable | startup + 126,896 | 24,576 |
| receipt | Mutable | Receipt root | 32 |

After both loans end, the caller zero-extends the provider's u32 result to u64,
stores it at startup offset 280 and returns it without remapping. Provider
writes and the incremented count survive nonzero returns. The caller neither
clears the receipt/tables nor rolls back their contents.

Three explicit offset/length intervals must remain byte-identical:
[0,272], [288,126608] and [151472,32768]. They cover all 159,648 startup
bytes outside the two observation words and table slab, including the entire
request and the earlier phase word. The test initializes that phase word with
a distinctive value to detect an accidental phase-2 write even when such a
write would be invisible on a normal runtime value of two.

## Two execution modes

The original-provider mode loads the natively admitted two-object graph.
The architectural publication oracle comes from the existing independent
test_disk_init_user_paging model, authored before this coordinator. It checks
all table bytes, the exact 17 published entries, receipt words, final walks and
unchanged bytes across both complete public roots.

Successful fixtures include low and high image layouts, literal last-fit table
and copy extents at the current 0x5df000 image limit, reversed and noncontiguous
physical page selections, hardware accessed/dirty variants, minimum metadata,
maximum arena count and a minimal containing image. Refusals cover request
geometry and wrapping extents, claim fields, first/last backing collisions,
table state, dirty receipts, replay and request/receipt/table precedence.
The original provider's exhaustive standalone campaign remains unchanged.

The controlled-import mode links the exact caller with a host-only C observer.
It records all six argument words, the incremented count, old status, phase,
request endpoints, table endpoints and receipt endpoints before writing.
It writes distinct full-width words into the table slab and all receipt words
for every selected u32 result, including errors. These effects make premature
clearing, omitted publication and rollback observable.

| Authored campaign | Coordinator calls | Provider-call attribution |
| --- | ---: | --- |
| Original two-object graph | 94 | 83 admitted original-provider calls; 11 outer-shape refusals |
| Controlled import graph | 107 | 96 measured C import calls; 11 outer-shape refusals |
| Compiled wrong callers | 17 | Separate normal-return control calls |

The two production graphs total 201 coordinator calls. Including compiled
controls gives 218 native coordinator entries. The original provider is
uninstrumented, so its 83 calls are explicitly attributed from the admitted
shapes; the controlled import count is read from the C observer.

The 83 original-provider calls comprise 33 expected publications and 50
expected refusals. The controlled matrix uses twelve u32 statuses, including
0x80000000, 0x80000001, 0xfffffffe and 0xffffffff, four counter boundaries
and two prior-status values. No controlled import is credited as an execution
of the original page-table provider.

Each of the 17 compiled controls must retain a reachable, normally returning
program and disagree with the independent oracle. Controls change accepted
root sizes, counter behavior, request/table bases or lengths, zero extension,
truncation, status storage/return, entry ordering, eager table clearing or
unowned phase publication. They use bounded views; compiler refusals and
traps do not count as successful controls.

## Retained evidence

Every production and control call compares all 184,272 root bytes and 128
guard bytes. Complete guarded before/after roots are saved in a compressed
trace. Independent readback recomputes every expected result and control
discrepancy without executing native code or adding call credit. An attempt
journal is written before each entry.

The report retains source snapshots, native compiler and object identities,
two identical empty-PATH compilations for every control, sealed linker inputs,
complete caller relocation binding, native loaded-text readback, command
outputs and the C observer object. The original two-object admission, complete
provider body and standalone stack proof are reread through the component
verifier before and after the campaign.

~~~sh
python3 -I -S -B tests/test_disk_init_paging_start.py \
  --native-report build/disk-init-paging-start-component/report.json \
  --output build/disk-init-paging-start-component-host
~~~

The full runtime must separately prove the real aggregate's ownership and
disjointness, preservation of every predecessor object, the complete boot-stack
path, CR3 reload ordering and PC/Q35 guest observations. Host buffer addresses
and table-byte reconstruction prove none of those physical or hardware effects.
This host campaign alone does not establish runtime qualification or full Linux acceptance.

## Observed host result and separate runtime evidence

[Run 49218973849](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49218973849) at source [ade4a88994329d67cfa590b4397501e364fc8934](https://github.com/TrillionniumFoundation/HeptaKernel/commit/ade4a88994329d67cfa590b4397501e364fc8934) printed **201 original coordinator entries** and **17 compiled normal-return controls**. The final host summary records **83 admitted original-provider calls**, **11 original-graph shape refusals**, **96 controlled import observations** and **11 controlled-graph shape refusals**. The host guest-execution count is **zero**. These counts are per-run observations of the existing corpus; original-caller entries are not renamed successful provider calls.

The same successful job separately completed the 71-target runtime matrix. Its final receipt binds 87 native objects, 86 unchanged predecessors, 64 VM dependencies and a 65,056-byte complete-image stack requirement. The host campaign's table-byte observations do not replace those independent runtime checks.

The [evidence directory](../validation/paging-start-runtime-20261214/README.md) retains the complete log, target inventory and exact printed CI receipt. The log contains **281,153 UTF-8 bytes**, SHA-256 **88ddf962d9dee3a625b43f639faf4c0aa9af4dd3cf3e51e99573d7fcf4c82434**. Its complete-runtime artifact is **16728825787**, **873,026,568 bytes**, SHA-256 **f7cbdd30397a66ddbd8a2ef438d1b870d8db2f63310976ecc4fd268aec3dfac1**. Full Linux acceptance remains **HOLD**.
