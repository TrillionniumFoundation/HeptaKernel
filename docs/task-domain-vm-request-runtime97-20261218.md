# Current VM-request ordinary behavior qualification

The current request graph completed 4,600 real ordinary native entries and its
final saved-evidence replay with process exit 0. The tested source commit is
`a6017ad4584e2ad46d09995402efd7ababcfcba3`, promoted to main as
`f4a148dbe81ad52d6852d2766bd3e5d9a0076b91`. Compact evidence is in
`validation/task-domain-vm-request-runtime97-20261218/`.

This batch adds the completed behavior evidence. It changes no HIA source,
native builder, object/model predicate, original workflow or machine code.
The request object SHA-256 remains
`63b7f40f05001e05b9c17c411452a84e354d6c91299ee89bcee7a9bb1bae439b`.
The five-object graph retains 16 metadata records, seven relocations and all
11 export stack proofs. Its largest standalone policy use is 65,104 bytes of
the fixed 65,536-byte capacity, including the original factor-three rule and
4,096-byte headroom. This is a standalone graph bound; an enclosing runtime
must prove its complete path separately.

## Completed execution and complete replay

| Observation | Actual result |
| --- | ---: |
| Attempted and returned native entries | 4,600 |
| Prepare entries | 2,120 |
| Validate entries | 2,480 |
| Distinct ordinary allocations | 12,504 |
| Exact-address root reuses | 1,296 |
| Fully retired lifetimes | 4,152 |
| Maximum simultaneously live roots | 5 |
| Maximum simultaneously live payload bytes | 501,840 |
| Complete live payload bytes compared and replayed | 3,016,437,208 |
| Complete live guard bytes compared and replayed | 3,532,800 |
| Complete dormant payload bytes compared and replayed | 11,834,880 |
| Complete dormant guard bytes compared and replayed | 45,056 |
| Final live roots | 0 |

The campaign covers complete request and retained-plan headers, private report
bytes, freshness, the full-u64 generation/phase/address rules, mmap first-fit,
munmap holes and ranges, mprotect boundaries, first-refusal order, output tails,
and retained histories. All declared ordinary lengths are genuinely backed.
Every active and retiring root has complete payload and guard observations.
Reuses keep the same actual address without resetting prior bytes, and storage
is released only after complete validation. Final replay rereads the complete
attempt, return, retirement and compressed root journals; it adds no subject
calls to the execution count.

Original provider calls are not separately instrumented or independently
counted. The report labels model-derived import paths as such. The retained
state, owner and mapping provider identities remain those of the already
qualified current graph.

## Identity and retained failure

The first preparation failed its exact current-model SHA check before any
subject was loaded or entered. That zero-entry failure remains in
`validation/task-domain-vm-request-model-binding-20261218/`. The model-binding
repair reconstructed both current model files from their prior pinned bytes
using only the recorded identity-constant substitutions; it changed no model
algorithm. The fresh v2 preparation and this campaign use those exact current
model identities and retain every module-path and source-reread guard.

The native build report is byte-identical to the strict report already retained
in `validation/task-domain-vm-runtime97-20261218/request-native-report.json`:
SHA-256 `410e6ba91222b5ee24ec4f014539a4cae052326985cb11b163444d9de6403ab9`.
The behavior receipt records the exact compiled and loaded native text, complete
source identities and all prepared inventory bindings.

## Recoverable raw evidence

The complete v2 prepared tree, completed host tree and command logs are retained
as `task-domain-vm-request-cold-20261218.tar.xz` in Library. The archive contains
439 files with 76,106,513 uncompressed bytes and is 10,908,988 bytes long. Its
SHA-256 is
`ad2d73465c82dc057a905e57d22599355b3e495b639ebd0311db1265da5f3686`.
The recovery locator records both the Library identifier and the earlier
checkpoint required to recover the unchanged native graph.

Every member name, length and SHA-256 was verified. Official Library
materialization reproduced the complete archive, and the original and returned
files had matching Library identifier/version attributes. Only the two verified
duplicate archive copies were removed locally. The raw host journals, native
objects and current inputs remained present when this evidence was frozen.
No signed transfer URL is included in the published evidence.

## Qualification boundary

These are ordinary native calls over allocated host buffers. Physical-address
fields remain data; the campaign performs no physical page access, live mapping
publication, zeroing, task activation, real syscall return or guest execution.
An admitted request remains a proposal and does not authorize a VM commit.
The default-kernel VM connection, physical ownership, complete runtime stack
proof and full Linux acceptance remain separate obligations. Runtime
qualification remains false and full Linux acceptance remains HOLD.
