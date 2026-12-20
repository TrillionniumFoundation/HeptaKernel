# Import-start runtime101 physical and ordinary transport binding

This candidate gives the retained import-start coordinator an explicit
619-byte control authority: the original runtime root occupies its first
512 bytes, followed by a separately named 107-byte canonical request copy in
reserved data padding. The complete 4 MiB disk and 9024-byte resident state
are separate authorities. The coordinator and its original HIA providers are
unchanged by this work.

## Final-image proof

`tests/disk_init_import_start_transport_binding.py` provides:

```python
physical_views(symbols, loads, resident_roots, linked_image,
               converted_image=None, original_images=None,
               original_resident_roots=None)
binding(linked, image, symbols, exports)
boot_progress_binding(linked, image, symbols)
```

Arguments after `linked_image` are keyword-only. Supply the new final ELF64
and ELF32 as `linked_image` and `converted_image`. `original_images` is a
two-path tuple containing the corresponding retained 100-object final ELF64
and ELF32. A full runtime qualification must supply it and require
`original_final_image_comparison.present == True`. A current-image-only
observation has no address-preservation credit.

The original resident-root list remains intact. The 107-byte copy is an added
authority outside every listed old root; the aggregate is not inserted as an
overlapping replacement root. All three complete public views are pairwise
disjoint and exclude all four original fixed-capacity stacks. Both final
images independently bind actual addresses, complete read-only bytes, and
load permissions. The old-image comparison requires every named data/BSS
symbol's absolute address and section-relative offset to remain unchanged,
including all four stack boundaries. Read-only offsets stay fixed while
actual address changes are reported: added text can move `.rodata` under the
retained linker script. ET_REL offsets are not used as absolute-image proof.

The transport binder checks original snapshot arguments and call, its full
64-bit zero guard, the new six-word coordinator arguments and call, and the
full 64-bit coordinator guard before exec-start. The copied host span is
58 machine bytes: 9 snapshot-guard, 35 argument, 5 call, and 9 final-guard
bytes. The old direct preparation/import assembly sites must be absent.
Original progress sites and events 2/11/14 use their unchanged byte binder;
phase4 is owned by the original preparation provider inside the separately
qualified complete coordinator graph.

## All original 576 vectors

The old Python transport and C fixture remain byte-for-byte pinned. Their
generator and independent 512-byte prediction are imported directly: all
16 counter boundaries, four dirty seeds, and nine snapshot statuses. No
original vector is removed or replaced.

The new host runs these vectors through all three HIA objects. Each sequence
starts with zero resident state. Subsequent attempts reuse both actual full
roots, and the next saved input must match the previous actual output. Of the
two snapshot-zero attempts per sequence, the first imports successfully and
the second returns full-width `EBUSY` from occupied state. Preparation still
publishes phase4 and the wrapped count first. Thus all 576 old memory
projections remain valid while the final scalar and successor admission use
the real coordinator result. Old projected zero is never substituted for
actual `EBUSY`.

Mandatory totals are 576 transport attempts, 128 native coordinator entries,
64 successful successor markers, 448 snapshot refusals, 64 coordinator
refusals, and 512 reused-root attempts. These are assertions for qualification,
not evidence that this document records an execution. The host marker returns
before actual exec-start.

## Process custody and independent replay

The ordinary PIE harness requests an anonymous mapping at `0x800000` using
`MAP_FIXED_NOREPLACE`. An occupied address or a different returned address is
rejected, with no replacing fallback. Only the newly owned mapping receives
fixture bytes; it becomes read-only before calls. Actual process-map
permissions are checked before and after the campaign.

Every attempt checks the full 4 MiB disk, canonical 107-byte request and copy,
complete 619/9024-byte roots and their real outer guards, loaded executable
text, all three actual HIA exports, the complete 58-byte transport, and
entry/call/return/exit RSP alignment and restoration. Link inputs are sealed
immutable objects. One independently authored ext2 image uses the original
debugfs payload/metadata readback at geometry 1024/128/revision0; this does not
claim a repetition of the separate 2600-attempt, three-geometry host campaign.

A separate executable contains only nine labelled C coordinator-return
controls, including high-word-only nonzero values. They check the final
guard and unchanged complete roots, count as nine C calls and zero native
entries, and do not replace any real-graph vector.

```sh
python3 tests/disk_init_import_start_build_support.py \
  --core-compiler /qualified/core/native-compiler \
  --disjoint-compiler-dir /qualified/disjoint \
  --subviews-compiler-dir /qualified/subviews \
  --compact-compiler-dir /qualified/compact \
  --output build/import-start-native
python3 tests/disk_init_import_start_build_support.py \
  --verify-only build/import-start-native/report.json
python3 tests/test_disk_init_import_start_transport.py \
  --native-report build/import-start-native/report.json \
  --output build/import-start-transport
python3 tests/test_disk_init_import_start_transport.py \
  --verify-only build/import-start-transport/report.json
```

Use a fresh source-bound native report from the same checkout: original
10 compiles, three gates, all three exports, full provider-object equality,
and the unchanged 65536-byte stack policy are required. Do not rewrite a
report bound to another checkout. Establish a private writable temporary
directory before importing verification modules.

Saved replay rereads complete binary input/output, full disk readback, every
journal row, all source snapshots and tools, sealed object identities, the
complete graph/stack report, and every saved artifact. It adds no native or
C-control entries. Original 120-second child-command limits remain. Failed
and incomplete output directories are preserved. This host work does not
qualify the full image, whole boot stack, device operations, QEMU, or Linux
compatibility; those require the separate full runtime101 gates.

## ELF layout regression

The shared ELF32/ELF64 parser names a segment's virtual address `address`.
The import-start owner uses that exact field for the unchanged virtual/physical
equality check and for comparing supplied load geometry with the actual images.
It does not accept a synthetic `virtual` alias.

```sh
python3 -I -S -B tests/test_disk_init_import_start_image_layout.py \
  --output build/import-start-image-layout
```

This separate functional fixture assembles the original and candidate boot
sources and links both ELF encodings with explicitly unexecuted symbol stubs.
It checks storage, real segment dictionaries, all 27 retained assembly boundary
bindings, the new import/progress bindings and ten refused address, permission,
containment, supplied-geometry and old-label cases. Original import labels are
required only in the original comparison image; the candidate's progress
binding uses the new coordinator. No stub is executed, and this fixture supplies
no HIA object, stack, runtime or guest qualification.
