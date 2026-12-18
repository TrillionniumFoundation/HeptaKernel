# Independent saved-data reader for the fixed VM accounting guest prefixes

The frozen reader checks the original 26-request program across all 27 fresh prefix captures. Its ACTUAL_BINDING remains None. No real guest capture has been reviewed or executed by this package.

The expected PMM state comes from raw Multiboot records, immutable ELF symbols, reserved intervals and first-fit page selection. Returned physical addresses, PTEs and PMM bitmaps never provide their own expected values. The mapping set starts at eight pages, including both fixed copy pages, and classifies total/exec/stack/data independently of raw PTE flag values.

Every returned record is 160 bytes and every official accounting record is 64 bytes. The checker covers all book slots, all permission bits of owned PROT_NONE entries, the two anonymous buffers, heap scratch reuse, PMM ownership, the six initial full user pages and copy pages. Hardware A/D differences are allowed only in the explicitly existing present fixed PTE roles. Fresh boot sessions retain all original QMP and process streams. Recorded original paths are compared but never opened outside the evidence root.

The new source is 473178c11c78af0d791f978a5e92373610f0c76c (88834 bytes). The separate authored-data test source is 4715af39afb012a8ae9d591f662e403aae721a4d. The final pure-data run passed141 cases: hand-written prefix states, raw firmware ownership, whole-context and all20 return-field mutations, PROT_NONE and scratch corruption, coherent-looking false PA/bitmap pairs, QMP write injection, dump address/path mismatches and missing launch evidence. These are synthetic unit tests. No actual guest, HIA program, native object, original reference test or QMP connection ran.

The reader streams one prefix at a time under96-file,64MiB single-file and128MiB per-prefix limits. This does not assert that storage for27 complete captures fits the original128MiB workflow budget. The future capture workflow must account for its actual physical files independently. The original180-second QEMU bound is unchanged. The reader creates only a bounded fresh report after the real literal qualification gate succeeds.

The original101 builder supplies guest.elf, guest32.elf, runtime.o and its complete report/byte-binding records. Their exact original statuses are preserved as pre-guest evidence. The future runner must use the existing frame_dumper hook and original loader-derived six-frame readout selection; its default six-owner-only PMM check is not a dynamic anonymous/heap ownership oracle. No injection hook is added.

This review does not cover arbitrary VM domains, SMP/NMI, live task or lock authority, complete private device/VFS scratch semantics, authentication of archived process records, or zero contents of newly allocated heap/anonymous frames that the fixed guest never accesses. The full source lists these limits in its result.

Original unit process receipts are preserved with their combined tool output; separate stdout/stderr were not captured. The local files are in /tmp/heptakernel-8180-vm-account-guest-prefix-reader/. Root alone publishes or activates repository work.
