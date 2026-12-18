# Linux bitmap weight HIA component

This inactive source package implements the pinned Linux __bitmap_weight provider and bitmap_weight public value semantics for x86-64 little-endian LP64. Both take a borrowed readbuf plus u32 nbits and return u32. The HIA view expands to pointer+length, so these are not drop-in symbols for the original raw Linux C ABI.

The provider needs word-padded storage: 8*ceil(nbits/64) bytes. It reads no byte at nbits=0, counts each full word, masks the final partial word, and ignores padding bits. Its private word counter clears one set bit per step. The whole old find-bit checked byte reader is reused with only its private function name changed. Public bitmap_weight makes one typed call into the provider.

Files in this package include the full nine fixed Linux sources, exact selected C reference definitions, source/ABI/complete metadata records, the word/count/address proof, and a fixed 1,414-record binary fixture with its canonical base64 transport. A separate per-bit oracle verifies every fixture bit and expected count. The native harness tests both exports in three placements, including a final readable word against PROT_NONE and an unaligned address. It also checks two inaccessible zero-size pointers, for 8,488 planned top-level HIA calls.

The finite execution plan preserves the original58c compiler and original supervision limits. It plans four compiler calls (two per new object), typed resolution of two exports/one import/one CALL, one GCC14 build, and one native run. Exact HIA metadata totals 1,024 bytes. It retains all original output, source, fixture, tool identities and failure evidence.

Current status is source-only. The runnable observer and its exact one-session request are separate forthcoming records. The 512MiB maximum word extent for UINT_MAX is covered by arithmetic proof, not by a test exceeding the fixed128MiB budget. No PMM/last-bit experiment is replayed, and no existing allocator, COW target or boot101 component is modified.

The initial padding-only fixture defect is retained under history with ROOT's original failure. Only195 payloads and dependent identity fields changed. The unchanged per-bit Python oracle then passed all1,414 corrected records and four negative numerical controls in a real data-only run. The typed reader is an explicit one-predicate specialization for the exact u32 interface; it does not relax the compiler or the original ELF/relocation structure.
