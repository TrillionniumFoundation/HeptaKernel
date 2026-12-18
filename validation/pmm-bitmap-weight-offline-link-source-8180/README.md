# PMM offline-link observer and original failure

This package freezes the reviewed five-command source and the completed first attempt. The original preparation passed. The original ld command for hw returned 0 with empty stdout/stderr; the observer subsequently returned 1 because its complete named-symbol Counter omitted a linker-generated local FILE symbol. The other four commands were never started. The original FAIL report and all original bytes are preserved without regeneration.

The observer uses the exact original ld and nine pinned libraries. Twelve original helper functions are preserved verbatim. It verifies all allocated input bytes with legal relocations, the five-object metadata concatenation, complete named symbols, static table types, segment permissions, and the original linker-script boundaries. The map is retained in full but is not parsed as semantic evidence. No compiler, assembler, objcopy, disassembler, Analyzer, native image entry, or guest is invoked.

The recorded pure-data checks cover all 26 input objects, 2,492 relocation equations across five proposed layouts, and 18 arithmetic boundary cases. These source checks are not successful execution of all five links. The independent review and any later exact symbol-gate recovery retain their own provenance.

The source plan/request retains its original pre-dispatch status and null result fields. Actual results are represented by the separate failure package, not written into the old source plan.
