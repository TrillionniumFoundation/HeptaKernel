# Native init-file acquisition coordination

The default disk-init boot calls `native_disk_init_exec_fetch` to acquire
`/bin/init`. HIA constructs the stat/read requests, requires a 48-byte stat
result, enforces the unsigned 65,536-byte file-size limit, reads the file, and
compares the complete 64-bit result with that size. It publishes the original
phase, parser-call count, and size observations at their original boundaries.

This owner performs bounded file acquisition. The existing ELF admission,
layout, page preparation, initial stack, and user entry owners still run
afterward. It does not implement `execve`, process replacement, or general
Linux filesystem semantics. The build report stays `runtime_qualified: false`;
full Linux acceptance stays **HOLD**. Guest evidence applies to its exact image
and recorded workloads.

## Native graph

`tools/author_disk_init_exec_fetch.py` authors ordinary HIA source, which the
existing qualified disjoint-view compiler compiles twice identically. The
compiler, locks, ABI, and native prelink gates are unchanged.

The new object imports the exact retained `native_disk_exec_parser` object at
two sites. No parser body or original object is changed. The old 32-object
graph remains intact. A separate two-object graph uses the existing gate24:
two objects, three ABI records, and two relocations. The final link appends
one caller to the previous 77 objects. The outer builder preserves the entire
preceding report and binds the added text and relocated calls in both ELF
images. It makes no unified mixed-profile admission claim.

## Three disjoint views

| View | Exact bytes | Purpose |
| --- | ---: | --- |
| Disk | 4,194,304 | Read-only snapshot supplied by the existing device owner |
| Context | 512 | Existing runtime observations followed by private work |
| Image | 65,536 | Mutable file buffer for later ELF admission |

The first 256 context bytes retain the existing runtime-state layout. HIA
writes only phase at offset 16, parser count at 64, and file size at 160.
Phase/count are published before each parser import, including when an import
later traps. Counts increment with the same `u64` wrapping behavior as the
old `incq`. All other prefix bytes are preserved.

| Private field or region | Context offset | Bytes |
| --- | ---: | ---: |
| Version, phase, calls, size | 256, 264, 272, 280 | 8 each |
| Stat result, read result, diagnostic, reserved | 288, 296, 304, 312 | 8 each |
| Stat request | 320 | 41 |
| Read request | 368 | 41 |
| Stat reply | 416 | 48 |

Private work must initially be zero. The runtime prefix already contains boot
observations and need not be zero. Stat receives `(0,0,0,9)` followed by the
nine bytes `/bin/init`; read receives `(1,0,65536,9)` and the same path. HIA
borrows these request ranges read-only. `file_stat` remains an alias of the
private reply. The old assembly request packets and parser shim are removed.

## Results

| Status | Meaning | Publication |
| ---: | --- | --- |
| 0 | Complete acquisition | Both results meet the bounded contract |
| 1 | Wrong exact root shape | All roots unchanged |
| 2 | Nonzero private work | All roots unchanged |
| 3 | Stat result differs from 48 | Full result retained in diagnostic |
| 4 | Size exceeds 65,536 | Diagnostic retains the original `-27` representation |
| 5 | Read result differs from size | Full result retained in diagnostic |

Status and diagnostic are separate: a zero stat result still causes refusal.
The read comparison uses all 64 bits. Assembly branches on status and loads
the full diagnostic on refusal. A successful stat publishes size before its
limit check. Partial provider output remains visible on failure; this is not
an atomic loader transaction. A zero-sized file passes acquisition and then
reaches the existing ELF short-image refusal.

## Assembly and stack proof

The migrated range previously issued stat, checked its result and size,
issued read, and compared its result. The new assembly supplies views and
branches on one native status. Measured development objects show boot text
falling from 4,790 to 4,666 bytes: 103 bytes in the acquisition range plus the
21-byte parser shim. Static request data decreases by 82 bytes. The HIA caller
adds 9,308 native text bytes. These measurements describe code provenance,
not a Linux functionality completion percentage.

The stack checker uses `boot_flow_end`, which must equal the syscall callback
boundary in both images; it rejects ambiguous old/new boundary symbols. Old
fixtures retain their parser-shim analysis. Every reachable direct call,
return address, spill, and manual alignment remains covered. The unchanged
requirement is `3 * bound + 4096 <= 65536`. The development image retained a
20,032-byte bound and 64,192-byte requirement; canonical evidence must prove
its own exact image without the candidate-only option.

## Qualification

`test-native-disk-init-exec-fetch` compares every byte of disk, context, and
image using the actual caller. Independently generated and dumped ext2 files
exercise the retained HIA parser at 1 KiB and 4 KiB block sizes. A separately
labelled C double records exact request packets and import-time observations
for shape/busy refusals, wrapping counters, full-width mismatches, and partial
publication. Double results are never described as real parser execution.

The canonical guest plan uses one image for the twelve default PC/Q35 cases,
ten additional init refusals, and the eight preceding piov2 cases. New
refusals cover missing init, a directory, an oversized file, an empty file
reaching ELF admission, and an invalid first data block. External QMP
observation checks the complete private work, original runtime state, stat,
image, and existing memory/CPU/device observations. The kernel contains no
expected-result or test-completion branch.

## Declared input completeness

A source-only reconstruction exposed six existing predecessor files read by
body-binding checks but absent from the earlier top-level input list. Five
already had complete nested snapshots; the FD-flags sidecar had an archived
full-file binding hash but no full source snapshot. A separate pinned-byte
supplement preserves the earlier reports and supplies those bytes. The
baseline builder now freezes all six before compilation.

The same reconstruction exposed ten original IRQ compiler qualification
inputs omitted from the runtime inventory: two overlays and eight old-profile
fixtures. They are restored against the unchanged compiler qualification
report and included by the timer builder. All existing compiler validators
run without changes. These are declared dependency fixes, with no replacement
compiler, modified fixture, or relaxed qualification condition.

The nested read-stage report also already froze its makefile and ten imported
control files, while the old outer inventory omitted them. The provider
builder now includes these eleven unchanged inputs before compilation. The
six-file predecessor supplement remains a scoped supplement; neither it nor
the earlier 324-entry inventory is presented as an exhaustive dependency list.
