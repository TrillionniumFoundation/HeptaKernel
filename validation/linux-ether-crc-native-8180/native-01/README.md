# Ethernet CRC actual native evidence

Status: the only admitted GCC build and native run passed. The original CRC32 and bitrev objects were reused; this phase made zero HIA compiler calls, zero provider recompilations and zero guest entries.

## Actual execution

ROOT admitted the exact frozen 4076bbb34045c2d14743c333ccf5b82b6eb4a839 method in 1ff29d3b4c376603dd8d1a1d9f0abe613d5ac636 after the bitrev qualification was published in 1b1de31f8375db3225ba180cab73efd70788a1a0. The initial exec chunk was c51b31, session 77438. That original session terminated in chunk 5541ee with exit zero. No started or unknown request was replayed.

GCC stdout/stderr and native stderr are empty. Native stdout is the complete 419-byte PASS record: 66,095 vectors, 396,570 ordinary calls plus four zero-length controls, 132,190 Linux reference evaluations, 66,095 independent polynomial evaluations, 1,160,718 input bytes and 3,248,701,440 complete backing bytes compared. Both command cleanups and final cleanup report all directly owned children closed, with no signals or reaped descendants. The report preserves complete argv, limits, streams, ownership scope and the actual result.

## Complete linked bytes

The saved image is 29,024 bytes. The repaired pure-data verifier 83fbbde59fbaa2e08238170b15bfa6595a2179ad checked all 7,780 HIA text bytes, including all twelve relocation patch bytes, and all 3,296 typed metadata bytes in Ether/CRC32/bitrev order. Eight exported-symbol anchors bind the three placements. Three original R_X86_64_PLT32 CALL relocations resolve to the unique defined providers with exact S+A-P values 4,844, 7,610 and 4,682. All fourteen complete native dynamic-relocation write extents are disjoint from HIA text. The HIA load mappings are read-execute and nonwrite, and the stack is nonexecuting.

## Preserved originals and transport

delta-originals.tar.gz.base64 contains a canonical base64 encoding plus one LF. Its decoded gzip has 28 regular tar members, totaling 414,663 raw bytes. The manifest binds every complete member identity and mode. The delta includes the exact method, full preflight, real exec receipts, all four streams, original report, full binary image and its canonical base64, repaired linked review, updated ABI/doc, full post-run custody and the pure sealing source.

The immutable 64-file pre-native compile baseline is referenced separately, including the unchanged 56-member original compile archive. All 73 frozen native-preflight inputs, six runtime tool files, 34 preserved compile-preflight paths (31 inputs plus three tools), and three original subject/provider object paths were reread and matched full bytes and modes. The 116 post rows include overlapping paths intentionally. Before the new custody/archive, the physical inventory counted 101 unique files: 49,391,739 logical bytes and 49,602,560 allocated file bytes. Adding the conservative 60 MiB reserve and 256 KiB receipt allowance gives 112,779,264 bytes, below the 128 MiB cap.

Independent transport validation decoded the complete 117,757-byte base64 leaf to 88,317 gzip bytes, checked the full gzip CRC32 (712999844), parsed all 440,320 tar bytes, and compared every member's complete identity and mode. Native bytes and final ABI/doc are also compared against their separately preserved originals.

The binary native blob is created using base64. Complete binary readback is established through the fetched canonical base64 leaf and decoded identity; no claim is made that the UTF-8 blob endpoint can decode an ELF image.

This evidence qualifies the finite x86-64 userspace library composition. Kernel runtime integration, NIC configuration, other architectures and full Linux acceptance remain separate work.
