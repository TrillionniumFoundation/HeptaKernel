# Runtime98 architecture input repair

Both actual fb4866 CI jobs reached the native build and failed its unchanged undefined-symbol assertion. The old main boot assembly/linker had been retained with the original runtime98 builder. This repair restores exactly arch/x86_64/disk_init_boot.S and disk_init_boot.ld from 714ab7997fd5f64596843139509744251c3f663d, including the nonallocated .hia.babi contract section.

The retained independent local assembler/nm comparison observes old 27 undefined symbols (12 missing, seven unexpected) and original candidate 32 exactly matching wanted. The original disassembly policy and exactly one relocation for every one of 27 runtime calls also pass. These are local original objects, not a downloaded CI artifact inventory. No HIA subject or guest was executed.

complete-evidence.tar.xz retains all 15 original local files (467,998 bytes) plus their manifest, 16 members. Both sources and linkers, both objects, original assembler outputs, complete nm/disassembly output and source-bound report are included. Every member was read back against its original. Archive 26,180 bytes, SHA256 a7384308298ff76e856ab72130088e35c0a2a5fde74c39c258aa27a46e96e4b1.

Both earlier eb678 preparation failures and fb4866 build failures retain their separate complete logs, exact API metadata and manifests. The additional input audit enumerates all 1,849 original production paths: 934 nonPython and 915 Python. Only the two architecture blobs differed; 1,847 were identical. That static inventory is not an executed dynamic source_paths traversal. The optional local traversal lacked sparse-materialized historical reference files; CI already passed source capture, and no Git-input absence is inferred from that local limit.

All HIA, compiler and lock bytes, 97 matrix targets, assertions and fixed stack budgets remain unchanged. Full runtime98, the positional-provider gate, the original final runtime receipt and independent IST1 proof still require successful execution. Runtime qualification is false and full Linux acceptance remains HOLD.
