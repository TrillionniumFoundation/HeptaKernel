# Boot101: exact ELF32 absolute-symbol transport and fixed paging ABI

The original build at b1161076e2717739daf7df8b403bcd9b95598b23 completed all twelve tool commands and failed in its whole-symbol check. Its original failure remains unchanged.

The object helper now admits only HIGH_ALIAS with the exact source-fixed local NOTYPE ABS attributes, value 0xffff800000000000 in ELF64 and zero in ELF32. All other named fields and the complete name set stay exact. The complete image, metadata, CALL, PT_LOAD and Multiboot predicates remain.

The runtime helper embeds the exact original 8,009-byte paging ABI and checks its byte count, SHA-256 and Git blob identity before parsing. This removes the unbound ambient ROOT lookup while preserving the original runtime assertions.

The saved original images pass both corrected helpers, all 100 native object admissions, 93 typed edges, 3 historical terminal edges and all 101 linked text spans. All 28 controls against mutated actual ELF bytes are rejected. The complete saved-data regression, original failed methods and streams are retained in ../vm-account-boot101-elf32-repair-8180/.

The active entry, bound alias, unbound template and workflow change only the two helper paths and their fixed identities. The 33 builder functions, original component binding, all process supervision and resource limits remain unchanged: 31 input roles, 18 fixed inputs, 175 success output members, 197 physical roles and 12 commands. The whole source inverses and an actual CPython AST/fixed-input review are retained here.

This activation requests a fresh exact-source boot101 build. It does not convert the original failed CI to success or claim a completed external-caller, interrupt or guest qualification.
