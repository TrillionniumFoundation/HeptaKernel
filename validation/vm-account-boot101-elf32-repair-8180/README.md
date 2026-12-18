# Exact ELF32 symbol transport and pinned paging ABI repair

The saved original boot101 artifact confirms one named-symbol mismatch: HIGH_ALIAS is local, NOTYPE, ABS, size zero and other zero in both formats. Its ELF64 value is 0xffff800000000000 and its ELF32 value is zero. The complete symbol sets contain 611 named symbols; the retained full tables contain 612 and 612 records, including unnamed records.

The object helper candidate accepts only this exact pair. Every other symbol retains exact value, size, info, other and section. The complete named sets must match. All original allocated sections, metadata, object text, declared CALL relocations, load payloads, load ranges, permissions and Multiboot predicates remain in place. No ELF bytes are changed.

A follow-on saved-byte invocation discovered that the original runtime helper's pages_start_physical_views used an undefined ambient ROOT to read compatibility/disk-init-user-paging-abi.json. The separate runtime helper candidate embeds the complete original 8,009-byte JSON from checkpoint b1161076e2717739daf7df8b403bcd9b95598b23 and verifies its byte count, SHA256 and Git blob. Every original assertion remains. The complete forward/inverse relation proves that nine other object-helper definitions and 36 other runtime-helper definitions are unchanged.

## Actual original evidence

Original run 50261991063, job 155022684873 and artifact 17212472425 remain FAILED. All 12 original metadata, assembly, static-link and format-conversion commands started once, exited zero and had empty stderr. The original failure occurred in the old whole-symbol equality predicate. It did not reach runtime binding.

The official 6,052,767-byte ZIP has SHA256 6ce31dd16521dbee493201c53a98a40221391105ca3de599b076f546d0b4f1bc. All 172 members were read with CRC verification. All 171 partial inventory entries match whole bytes, SHA256, Git blob and original mode. Total uncompressed payload is 22,160,622 bytes. The ZIP's original executable-file mode0700 is distinguished from the diagnostic's data copies at mode0600. The complete ZIP remains at /tmp/heptakernel-8180-boot101-elf32-data-review-01/original-artifact.zip and in the official artifact; its independent publication is handled by the original custody lane.

## Three saved-data attempts

Attempt01 stopped because its authored original-error comparison incorrectly expected a string; the unchanged original report uses a dictionary with type, message and notes. Attempt02 used the exact dictionary and successfully reread all 100 objects, reproduced the old symbol-gate rejection, passed the narrow candidate's full image checks and rejected all 28 actual-byte mutations; it then raised the original runtime helper's undefined-ROOT NameError. Attempt03 used the separately frozen pinned-ABI helper and passed the full runtime byte predicates as well. Original failures, source versions, stdout and stderr all remain available.

The final data method is 86e023318b2203ac2c42294febe6abb66b9393dd. Its actual local invocation used Python3.13.5 with -I -S -B and completed with exit0. There were zero HIA/compiler/linker/objdump/Analyzer/native/guest invocations by these data reviews. Loading and calling the pinned Python byte helpers is recorded explicitly. This is not a new boot build or a guest qualification.

The 28 negative controls mutate complete actual ELF byte copies: both formats, HIGH_ALIAS and an ordinary mapped symbol, value/size/info/other/section fields, omitted names, renamed HIGH_ALIAS, and alternate high-word values. They are finite tests of the exact symbol interface, not exhaustive runtime coverage.

## Custody and bounds

The 37-member lossless regression archive retains all three methods, both helper candidates, every original data-review output and all six stdout/stderr streams. The archive roundtrip verified every member byte and mode. The original ZIP is not redundantly included in this regression archive. The complete archive manifest records its identity and unchanged shared path.

Each invocation retained its explicit source/ZIP/output/interpreter budget. A separate wider final measurement includes every historical attempt, the original ZIP, all original streams, interpreter, archive, base64 transport and archive manifest: 33,850,565 bytes, below 128MiB. Per-file64MiB, memory2GiB and a 240-second data-only deadline were unchanged across the final method. The final Python binary identity was measured after execution only; this is not a claimed before/after toolchain observation.

The method's optional fixed-artifact HTTP path was not exercised locally. No new CI workflow was activated because the local data channel recovered first. The original expired-reference/DNS read failure and subsequent successful default-proxy reference read are separately recorded; no signed URL is published.

## Activation boundary

ROOT owns active builder and workflow propagation. Both helper paths and their exact FIXED_INPUTS identities must change together; both workflow push/sparse path pairs must follow. Existing saved-review, caller context, encloser, suffix and output-contract pins require the same helper/builder identities. All future actual175/seven-output/caller/guest qualifications remain null until actual successful observations. No branch/ref is changed by this packet.
