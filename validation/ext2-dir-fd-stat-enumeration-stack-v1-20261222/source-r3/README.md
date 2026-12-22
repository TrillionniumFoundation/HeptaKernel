# Ordinary enumeration stack source revision 3

This is source-only qualification of a third source revision. The capsule contains no new HIA compiler run, native subject call, gate call, guest or privileged operation. It preserves the second revision and its actual failed stack evidence. It does not declare the third revision's compiled stack bound or default syscall integration.

## Actual second-revision blocker

The six-object R2 graph's original stack checker analyzed all nine exports. Probe passed at 65,248 required bytes; replay failed at 65,776, above the unchanged 65,536 budget. Its replay body bound is 20,552 bytes, plus an 8-byte caller return, then the original factor three and 4,096-byte reserve.

One new read-only invocation of the exact recorded objdump decoded the complete enumeration text span of the existing ordinary library. It identified the critical prefix as replay export shim at 52,341 (0x70 frame), replay body at 4,991 (0x3f0 frame), unchanged doe_provider body at 29,204 (0x2c0 frame), then native_ext2_dir_fd_dispatch at 224,483. The larger prepare, observe and finish frames are not active across this provider path. The actual caller instructions assign each scalar or block parameter a separate 16-byte slot.

Two preliminary pure-reader attempts failed before running a decoder: the first treated static_text_binding as the per-object map; the second assumed private function symbols existed in the ELF. Their actual failures remain in the raw process responses. The successful diagnostic uses the exact objects submap and actual export call instructions; it does not invent private ELF symbols or execute the library.

## Source change and bounded equivalence

R3 preserves all 19 original non-export helper functions exactly, and its author reconstructs both complete original exported function bodies byte-for-byte. The public ABI remains image readbuf, owner mutbuf and system mutbuf; owner is 1,336,192 bytes, system 122,880 bytes, with two exports and one external import.

Three small read-only helpers perform the same eight-byte reads of saved cursor at 18,880, completed bytes at 18,864, and original raw count at 18,944. They run before the provider, in the original order. Their scalar results remain in the small replay caller across the provider. This removes its four offset/width constants.

The fifth removed constant was the zero used to test observe's result. Original doe_candidate requires a positive candidate byte count no greater than 4,096. A successful original doe_prefix requires completed to equal the candidate count or to be strictly smaller. Therefore the already-captured completed value is between zero and 4,096. The unchanged observe helper returns only zero or unsigned -5. On this exact domain, unsigned observed <= captured_completed is equivalent to observed == 0. The author and ABI state the bound; source controls check all 8,194 combinations of both statuses and all allowed completed values.

No post-provider read substitutes for those captured values. R2's five split transaction helpers are unchanged. Probe's selected index is still captured before the provider; candidate result/cursor/generation and request checks retain their order. Replay restores the original count before reading the resulting candidate and recording replay result/cursor. The original restore, READY, DONE and fatal paths remain distinct.

The new source has 29 functions: two small exported callers, eight private split/capture helpers and 19 unchanged original helpers. Replay's source local-definition count is 10, compared with 15 in R2; probe remains eight. Removing five 16-byte slots predicts an 80-byte frame reduction in the observed compiler layout. This source capsule does not count that prediction as compiled stack qualification. A fresh complete six-object graph must establish the actual bound with the unchanged policy.

## Actual source checks and provenance

Job `1a29fd153f1-d253-d461` succeeded with exit 0, no cancellation and no timeout. It ran author generation with its manifest, independent author check, and 11 source controls. The source controls include full inverse reconstruction, original-helper and source-pin refusals, transaction ordering and bounded predicate equivalence. The commands and their complete stdout/stderr, input snapshots and before/after identities are retained.

A first read of the job status and output encountered an SSH read deadline. A read-only query of the same durable job then returned its successful terminal state and original streams. No second source job was launched. The raw timeout responses remain distinct from the actual execution result. Large unsigned values in the authoritative Python JSON remain exact; the summary expresses the unsigned error as a decimal string.

## Archive and limits

The archive contains all 16 source-check inputs, complete command streams, the source R2 capsule, the actual R2 ordinary ELF/object/stack/report used by the read-only diagnosis, complete decoder output, driver text and original tool responses. The observed-R2 subset supports this diagnostic; it does not replace or requalify the original full graph closure. Root retains the separate complete failed graph evidence.

Every archive member is a regular file with a safe unique relative path. The packager reads each member fully, checks its length, SHA-256, Git blob identity and mode, and compares its bytes to the frozen payload. The archive's PASS means those integrity checks passed. It is not a native, privileged, guest, default-runtime or full-Linux acceptance result.
