# Public f0 wrapper data checker: saved-receipt correction

This revision remains source only. Neither source-stage `081422b9213f0b7ddfe2b22b3564b894d91903da` nor this revision has been syntax parsed, imported or called by this agent. No wrapper or target was executed.

## Fixed interface correction

ROOT found that the immutable family projection `faacb240cce40ffb7aee4d7d727dc958098e69a5` represents each after-read as an envelope with exactly `equal_to_before` and `whole` fields. Its before map holds the complete receipt directly. The previous source compared those two maps without unwrapping the saved representation.

The new source requires both maps to be dictionaries, requires exactly the same 37 role keys, and, for every role, requires the exact two envelope keys, a literal true equality flag, a dictionary-valued whole receipt and complete equality with the original before receipt. All 37 original saved envelopes were inspected as JSON data and meet that shape. The separate raw-inventory record really has direct receipts on both sides; its original equality check is unchanged.

The correction changes one complete block in `bind_saved`. Every other top-level definition is byte-identical. The accompanying relation records the precise old and new text and whole-source forward and inverse equality. The manifest changes only the method identity. The recipe updates the method/manifest identities and repository paths and the corresponding two command checksum arguments. The local future root, all 35 fixed inputs, all four host pins, budgets, expected counts and qualification conditions are unchanged.

## Preserved scope

The proposed new method reads complete saved sources, original ELF files as ordinary data, the raw inventory and its original execution, the adopted private-function projection and exact compiler-lowering source. It plans to decode only the 881 public-wrapper bytes and 940 entry-prefix bytes using the new narrow whitelist, then check conditional internal-slot/return/stack relations. It does not execute any archived member, decoder, compiler, HIA module, CPU emulator, native object, guest or owner.

The nine public wrappers and seven unmatched complete private f0 bodies are still unqualified. The two already matched private f0 bodies retain only their earlier conditional scope. The complete private-function semantics, transitive stack bound, mapped memory, physical nonaliasing, normal callee return, behavioral frame preservation, nonvolatile state, interruption exclusions and CET assumptions must not be inferred from the wrapper byte inventory.

## Future work and custody

The source-stage READY `d1c2613fa12421cf4b37f66ad5d8aad41172932b` is immutable history; its schema defect was found before a method gate. No failed method execution was invented. Independent source review, a complete new static preparation and a separate ROOT first-observation gate remain required. The original raw capture and nine-object actual packets are unchanged and are never replayed.

Use this directory's exact source, manifest and recipe together. Do not substitute the earlier source-stage checksums. ROOT remains the only ref writer.
