# Versioned domain ownership and initial paging on runtime97

This increment integrates 24 existing additive paths from
`10fdccf714692f1b7ad6c74cd3b127a81c65bd6b` after the frozen task/pool batch
`deb7474328abce70a248f5740fa5753fc81f4618`. All 24 imported paths retain their
exact upstream bytes. `tools/task_lifecycle.mk` adds an aggregate
`test-task-domain-native` target and separate owner/paging targets with fresh
output directories. No default kernel build or legacy HIA consumer is changed.

## Qualified ordinary behavior

| Component | Strict native graph | Complete standalone stack requirement | Fresh host calls |
|---|---|---:|---:|
| Domain owner | 1 object, 3 ABI records, 0 relocations | 54,880 / 65,536 bytes | 2,381 |
| Domain paging | 2 complete objects, 6 ABI records, 1 relocation | 59,824 / 65,536 bytes | 4,724 |

Both strict builds passed the original capacity-24 native gate, double native
compilation, complete object/text/metadata binding and the unchanged
`3 * (complete export bound + 8) + 4096` stack rule. Paging retains all three
exports and the whole original domain-owner object. Its two added exports do
not substitute a local shortened ownership check.

The owner campaign returned from all 93 initializations, 2,137 per-domain
checks and 151 paired-owner checks. It compared 111,648,256 complete payload
bytes plus 1,257,728 guard bytes, including 232 actual retained-root reuses.
The paging campaign returned from all 653 initializations and 4,071 checks.
It compared 854,250,560 complete payload bytes plus 3,628,032 guard bytes,
including 6,730 actual retained-root reuses. Both campaigns finished their
complete source/image/journal/model replay successfully. Every declared root
was a sufficient ordinary allocation; physical address values stayed data.

The paging model attributes 4,338 paths to the original owner checker. That is
an independently modeled path count with whole-object binding, not an added
provider-entry counter. No provider code or imported native text was modified
for instrumentation.

## The ownership boundary now represented

The paired producer emits HKDDOM01 records for two disjoint physical windows:
slot 0 uses `[0xc01000, 0x2000000)` and slot 1 uses
`[0x2000000, 0x4000000)`. Their initial roles are code, stack and four data
pages. The old full-window HKPMM001/HKUSR001 records retain their original
layout and guards, including their different claim role order.

The new 4,640-byte owner contains complete PMM metadata plus its own 544-byte
anonymous-page book. The checker requires exact equality between occupied
metadata bits and the union of the six retained initial pages and the unique
anonymous book pages. It rejects hidden allocations, missing owners,
duplicates, cross-domain values and overlap between initial and anonymous
sets. The paired check binds each owner to its corresponding domain ordinal.

The paging consumer accepts its actual new domain layout through that complete
owner checker. It constructs and compares all 3,072 table words and the
128-byte versioned receipt, for a complete 24,704-byte output. Its supplied
image, copy, guard and context extents must satisfy the complete local
nonoverlap rules. The code/stack order is explicitly converted at the address
lookup; no old claim is fabricated.

Paging remains initial construction: the owner must have generation one, an
empty anonymous book and exactly the initial claimed metadata. The output is
a checked ordinary table image. It is not an activated address space. The full
physical reservation, cross-task resources, actual root identities, immutable
boot/pair provenance and a unique live owner still require runtime binding.
Neither a domain ordinal nor an anonymous-book generation identifies a task
incarnation or the current CR3/TSS/GS state.

## Evidence and reproduction

Exact reports, source identities and import hashes are under
`validation/task-domain-runtime97-20261218/`. The report identities refer to
the actual integration worktree where they ran. They do not claim that a later
publication commit had already run on CI. Existing upstream authoring documents
are retained as historical source; these fresh reports supply current evidence.

```sh
make test-task-domain-native \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/path/to/disjoint-compiler
```

The corresponding explicit preparation/build/host commands were run for both
components, and the new Make target was dry-run checked. A fresh invocation
retains all native outputs and complete raw journals in its chosen build root.
This checkpoint publishes compact exact reports and keeps the full owner and
paging raw artifacts in ignored `build/` rather than duplicating their large
journals in Git.

The prior task/pool batch's duplicate journals and prepared/input snapshots
were removed only after both current-file and retained-archive member hashes
matched. Their complete 169,854,492-byte archive remains recoverable under the
original build locator; retention receipts in this increment identify every
removed duplicate. Restore those archive members before replaying that older
host campaign. Current owner/paging outputs and all active native identities
were preserved.

## Next consumer seam

Default VM/usercopy consumers still require the separately versioned request,
state and transition family. Its current request/state sources must be bound
to the same fresh native object identities in every downstream consumer. An
older behavior pin is not replaced by accepting whichever object is present;
new strict complete reference builds and explicit source identity updates are
required before any subject load.

Actual PMM effects, per-page physical zero-before-retain, page-table
publication/invalidation, live commit, exclusive workspace ownership,
selected-task hardware identity and default wait/exit remain separate runtime
obligations. These ordinary results add no guest executions and grant no
default task activation, fork, reclamation or full Linux acceptance.
