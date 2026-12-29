# Cross-target actual syscall number inventory with separate original, extra and HOLD scopes

The exact two generated-header/real ELF numeric evidence packages are
rejoined without double-counting the earlier standalone x86 evidence.

| scope | true target profiles | actual numeric macros | matched original selected source rows | explicit original visible rename |
|---|---:|---:|---:|---:|
| original UAPI target-qualified | 21 | 8295 | 8275 | 1 |
| actual x32 additional ABI | 1 | 376 | 375 | 0 |
| genuine explicit Hexagon v60 only (original v2 HOLD) | 1 | 347 | 347 | 1 |
| original Xtensa generated text only (FSF core HOLD) | 0 | 0 | 418 text rows separately | 0 |

Across numeric scopes: 9,018 actually compiler-emitted constant numbers,
8,997 selected original rows matched (8,995 directly named, two visible
original wrapper renames), 21 additional actual included-header macros,
9 namespace metadata macro occurrences and 16 architecture-private/named
macro occurrences. Forty original generator product memberships exactly
replayed, 23 active headers. The observed Xtensa original generated text
and its 418 rows are separate, with no target compiler/preprocessor.

The content-addressed row tables include exact original source table/ABI,
original row and entry fields as text metadata, actual offsets, explicit
wrapper source Git blob where applicable, and actual visible macro/value.
These do not imply runtime dispatch/implementation or alias argument/behavior
equivalence. Inventory completeness and full HIA rewrite flags remain false.

Replay: python3 validation/linux-uapi-syscall-number-inventory-20261224/replay.py.
