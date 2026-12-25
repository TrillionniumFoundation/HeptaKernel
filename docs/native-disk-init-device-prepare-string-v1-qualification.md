# Actual runtime103 device/string qualification — 2026-12-25

The versioned device-preparation coordinator and complete HIA string provider
now execute in a separately built x86-64 kernel candidate. The original 101
native objects remain intact. Two appended whole objects give 103 objects,
with 131 native external call relocations and the same 25 assembly call sites.
The existing device-preparation call selects the new coordinator, which clears
the original 256-byte ordinary RAM context through `native_linux_memset_v1`.

The frozen candidate source starts from `4b60f2b7` plus the exact 13 source
files listed in the qualification summary. Its original baseline is the fresh
101-object build from `832fb7d4`. Every candidate file matches the corresponding
published implementation byte for byte. The whole caller and provider objects
match the separately qualified two-object component; this identity comparison
does not count the earlier 4,048 host calls as new remote calls.

## Actual executable and complete static checks

The actual ELF32 boot image is **2,530,632 bytes**, with SHA-256:

```text
237c5d28e010482899884ee5ffc3f1a1434a732aa2bdf984f1a0805729004422
```

Both ELF formats pass complete native text, exports, metadata, relocation,
physical-root and call-transport binding. The allocated section universe is
exactly `.multiboot`, `.text`, `.rodata`, `.data` and `.bss`; both images retain
the two original RX/RW load segments. Boot, fault, syscall and callback stack
proofs run on the actual 103-object image with their original capacities.

Six controls against copies of the actual executable are rejected: modified
native text, modified caller metadata, modified provider metadata, a missing
provider, reordered objects, and the same extra allocated section added to
both image formats. None executes a modified image. The original candidate
files remain unchanged. Ten separate source, transport and case-selection
controls also pass.

## Actual guest execution and independent saved readback

The same image completes all 34 cases in the four selected original campaigns:

| Campaign | Actual boots |
| --- | ---: |
| Writable media | 12 |
| Readonly media | 12 |
| Process exit | 6 |
| Timer / IRQ | 4 |
| **Total** | **34** |

Together they observe **1,074 syscall entries and 1,068 completed returns**.
The six terminal process calls account for the difference. The timer cases
record **722 CPL3 hardware IRQs** and execute all **32 original corruption
controls**. PC and Q35, both ext2 block sizes, refusal paths, process statuses
and both timer observation boundaries retain their original stimulus and
observers.

An independent process re-reads all 34 saved cases and recomputes their full
original observations, including physical dumps, CPU/PIC state, complete user
frames and timer invariants. It passes with zero new guest boots, native host
calls or compiler executions. This is separate from the saved check performed
inside the original guest runner.

## Retained evidence and remaining qualification boundaries

The original records are retained in
[`runtime-r2/`](../validation/native-disk-init-device-prepare-string-v1-20261225/runtime-r2/).
The complete build and guest JSON reports are losslessly compressed; their
30,065,784 original bytes occupy 1,971,931 gzip bytes. The export manifest binds
both representations, and complete decompression must recover the original
identities. Stage reports, original process output and the initial checkout
failure are retained separately. Complete build and guest artifact trees remain
on ai395 at the paths recorded in the summary. This report collection is not a
portable copy of that complete tree.

Additional postqualification work has distinct evidence: strict QMP protocol,
command and stimulus cross-binding; the original stack mutation cohorts under
explicit 103-object admission; and a managed cache for this candidate. The
frozen original summary records their status at export time and is not rewritten
when a later qualification completes. In particular, the original QMP dictionary
readback alone does not reject every duplicate or error response. The strict
qualification layer must close that boundary before a final saved qualification
is claimed.

The current workflow lists **83 named Make targets**. These 34 boots cover four
guest campaigns, rather than 34 targets. The
[source inventory](../validation/runtime-target-inventory-20261225/source-inventory.json)
keeps the two counts separate. Complete current-image target coverage, default
selection, SMP and the whole-Linux gates remain separate obligations.

The default runtime remains the original 101-object selection. This increment
establishes the real device/string caller in an explicit 103-object image; it
does not set `full_rewrite_complete` or `inventory_complete`.
