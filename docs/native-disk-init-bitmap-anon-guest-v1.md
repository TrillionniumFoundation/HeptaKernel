# Native HIA cold-to-anonymous bitmap lifecycle

One freestanding x86-64 guest now executes the complete connection from cold
memory discovery through the live bitmap allocator to anonymous page mapping,
protection changes, retirement and zeroed reuse. The image links **18 actual
HIA objects**, including the privileged publication and zeroing terminals.
The allocator state handed to the anonymous coordinator is the state produced
by the same guest's cold-memory call.

## Measured execution — 2026-12-28

The [complete retained evidence](../validation/native-disk-init-bitmap-anon-guest-v1-20261228/README.md)
contains eight original QEMU executions. PC and Q35 each run at 8, 16, 32 and
64 MiB. All return the expected QEMU exit status 33 with empty stderr.

| Memory per machine | Guest result | Native entries per guest | Complete page records per guest |
| --- | --- | ---: | ---: |
| 8 MiB | Cold call returns `-ENOMEM`; handoff preserves phase zero | 2 | 0 |
| 16 MiB | Complete lifecycle | 10 | 32 |
| 32 MiB | Complete lifecycle | 10 | 32 |
| 64 MiB | Complete lifecycle | 10 | 32 |

The combined observations contain **64 native entries**: eight cold calls,
fourteen handoff calls, six anonymous initializations, and thirty-six anonymous
syscall-entry calls. There are **192 complete 4 KiB page records**, covering
786,432 bytes of physical and virtual reads. The independent integer/set models
predict 408 provider events; that number is a model result, not an instrumented
provider-call count.

The qualified sequence is:

| Stage | Operation | Checked result |
| --- | --- | --- |
| 0 | Cold memory discovery and claims | Complete memory-start state and original six claimed pages |
| 1 | Bitmap/anonymous handoff | Cleared context regions, retained live allocator and phase transition |
| 2 | Anonymous initialization | Validated coordinator, ownership and shadow tables |
| 3 | Repeated handoff | `-EBUSY`, preserving both live roots |
| 4 | Map three pages | Zeroed physical and virtual reads, then complete pattern writes/readback |
| 5 | Protect three pages read-only | Expected leaf permissions and retained full-page content |
| 6 | Restore read/write protection | Expected leaf permissions and retained full-page content |
| 7 | Unmap the middle page | Exact ownership change and preserved neighboring pages |
| 8 | Map one page again | The same middle frame is reused and completely zeroed |
| 9 | Unmap all pages | Empty anonymous ownership book with the original cold claims retained |

## Independent semantic replay

The data-only reader starts from the captured physical firmware inputs and the
actual final ELF geometry. It predicts cold memory startup with an independent
model, then predicts each anonymous transition with separate coordinator,
mapping and ownership models. Each transition compares the complete 77,920-byte
state where the model defines it, including the full 40,960-byte anonymous
context, allocator request/reply scratch and four cold counters. Cold boot's
private scratch outside its defined receipt and canonical mirrors retains an
explicit unverified flag; the complete 61,504-byte memory-start result is
compared.

The reader also checks all six original root-table pages before and after each
entry, state/phase/stack guards, and continuity between entries. Hardware
accessed/dirty changes are admitted only for appropriate present entries and
observed active leaves. Full physical and virtual page contents must agree
with the expected zero or lifetime-specific pattern. It rejects missing,
duplicated or reordered lifecycle/page records and trailing output.

All **178 semantic corruption controls** are rejected across the eight cases.
These change observations such as a full-width return, allocator byte, active
leaf address, guard, physical owner, zero page, retained page or reused page.
They exercise semantic checks independently of file identity checks. A separate
root process reran the full eight-case reader and controls successfully.
Neither replay runs compilers, subject entries, privileged instructions or
additional guests.

## Build, machine binding and source identity

The cold graph contributes eleven objects. Mapping, shadow publication,
ownership, coordinator, privileged publication and zeroing contribute six;
the handoff contributes one. The cold and anonymous sides share their real
bitmap leaf/adapter objects. No provider doubles are linked.

The build proves every native text byte in the final linked image, allowing
exactly its declared call relocations. ELF64-to-ELF32 conversion preserves all
allocated sections, HIA metadata and loaded bytes. Final symbol geometry binds
state aliases, the six original page-table pages and the anonymous tables.
The native call graph requires at most **76,432 bytes** under the repository's
stack policy, within the actual guarded **262,144-byte stack**.

The original executed build retains 261 source files and 768 artifacts. The
final reproducible build records 268 source files and 683 artifacts after
source-dependency and runner-snapshot fixes. All eighteen native objects,
the observer object and both final ELF files are byte-identical between those
builds. The original execution reports continue to name the original build;
the rebuild receives zero additional guest-execution credit.

The executed ELF32 image is 513,652 bytes with SHA-256
`3c1376f5e89c4ecc0133028a3508276df58417fa98c48795c5698b0306004bdc`.
Source snapshots, original process declarations and results, compressed/raw
traces, complete build outputs and later readbacks retain separate identities
in the evidence archive.

## Reproduction

The new Make entry performs source checking, pinned compiler restoration,
image construction, all eight QEMU executions and independent semantic replay
in dependency order. Use a fresh absolute output directory:

```sh
make -j4 -f tools/disk_init_bitmap_anon_guest_v1.mk \
  HIA_ANON_GUEST_ROOT=/absolute/fresh/bitmap-anon-guest-v1
```

The GitHub workflow `hia-disk-init-bitmap-anon-guest-v1.yml` uses the same entry
and retains its complete output. The runner saves its own source before
execution. For a source-only check:

```sh
make -f tools/disk_init_bitmap_anon_guest_v1.mk check-bitmap-anon-guest-source
```

The saved reader accepts repeated `--execution` arguments for disjoint partial
campaigns and requires their union to be exactly the eight specified cases.
It maps original absolute output names to retained local files without editing
the original reports. `--build-report` must name the original executed build,
including its complete frozen artifact directory.

## Remaining integration scope

This fixture runs on one BSP at CPL0 with maskable interrupts disabled. It
observes actual privileged table publication and page writes, while the named
anonymous syscall entries are direct native calls. CPL3 syscall instructions,
hardware permission-fault probes, SMP ownership and default-runtime adoption
remain separate qualifications. The assembly header initialization retained
by this 18-object image is being replaced by the separately qualified
[HIA configuration owner](native-disk-init-bitmap-anon-config-v1.md).

The repository's broader acceptance inventory remains at 17 system gates,
422 x86-64 syscall obligations and 659 source-family obligations. No completed
gate or Linux-wide completion is inferred from these fixture counts.
`full_rewrite_complete=false`, `inventory_complete=false` and full Linux
acceptance `HOLD` remain unchanged.
