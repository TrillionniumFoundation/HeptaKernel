# Fixed f31 suffix: first raw-data decode

This packet preserves the first invocation of the new, narrowly scoped suffix decoder. The original terminal `b407b9` completed with exit code 0; stderr was empty. The complete report is 514,666 bytes, Git blob `56d4f79be95acf4f6a8b1be56f6cf7e5b6260ba8`, SHA-256 `eb76083e7dfb4fb6b6f373cab5f210d2982f6ef13b89056dd9034cc9517aa41f`.

## What this observation establishes

The new method independently decoded exactly 154 instructions over .text offsets [57743, 58697), covering all 954 bytes. It first read opcode, REX, ModRM, SIB, displacement and immediate fields from the fixed current object. It then compared the resulting instruction framing and normalized operands with all 154 saved listing lines. No saved listing operand was used to repair or select a raw decode.

The method also read the previously preserved prefix report as data. Its 177 f31 records cover [56698, 57743); each recorded raw instruction was compared with the same current object's bytes. The saved prefix and newly decoded suffix together cover 331 records and all 1,999 bytes of f31. The prefix decoder was not rerun. This byte-coverage join does not by itself establish complete HIA/CPU semantic equivalence.

The suffix graph contains 158 edges and retains both incoming edges from the old prefix:

| Predecessor | Entry | Boundary condition |
| --- | --- | --- |
| CALL at 57738 | 57743 | Requires a separately justified normal callee return; no register or flag values are initialized here. |
| Direct jump at 57677 | 58657 | Enters the invalid block directly; it does not pass through the callee. |

LEAVE/RET pairs at 58655/58656 and 58695/58696 remain explicit architectural return boundaries. The additional checked-shift branch at 58474 targets SHR at 58478 and retains the UD2 path at 58476. No trap-unreachability or actual RET-success claim follows from this decode.

## Narrow OR extension

The sole ISA-profile extension relative to the previous decoder is the exact encoding `48 09 c8` at 58549: the 64-bit register RCX OR into RAX form. The decoder rejects other REX values, memory forms, widths and register pairs for this opcode. Its annotations set CF and OF to zero, define PF/ZF/SF from the logical result and mark AF undefined. Operand values are not evaluated.

The unchanged shift annotations retain count-zero preservation, count-one OF semantics, and greater-than-one OF undefined. CALL effects and callee behavior are separate contracts. The suffix contains no additional CALL.

The actual run completed 154 final-byte truncation refusals, four rejected OR forms, one rejected saved-listing OR memory form, and one rejected branch to an instruction interior: 160 finite data-profile controls. These are decoder checks, not CPU tests or a general ISA-completeness claim.

## Fixed source and inputs

The new source is Git blob `6a521ac96722ef354d09f2fbe154b505fe611ce3`, 51,416 bytes, SHA-256 `54cafa7d1db8dafb36a062879f9e359a7a66e5013e54b63d87985ff0753fc979`. Twenty-one complete definitions are byte-for-byte copies of the frozen prefix source. Three definitions contain six recorded, exactly reversible source replacements. Six scope-specific definitions implement the saved-data join, graph, controls and entry point. The baseline file is a pinned data input; it is neither imported nor executed.

`recipe.json` records all six complete input identities and the exact invocation. Its source-phase statement that the new decoder had not yet run is preserved as historical preparation. The actual observation is recorded separately in `original-executions.json`.

The current object is the complete 73,120-byte original `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`, with complete .text identity checked independently. All three prior CALL operand changes are outside the new suffix. The method reconstructs the complete old listing bytes, applies only those already frozen 12 operand bytes, checks full current text equality, and checks inverse full-object identity. This step is saved-data custody, not execution of an old analyzer or disassembler.

All six inputs and the new method were read completely again after the check. Each output was written freshly as mode 0600 and read back. A later independent saved-output reader rechecked the source and all six inputs, the full report identity, complete stdout and empty stderr. The report was transported in three bounded data reads and stored in Git without rounding any original integer. Full Git readback equals the original report bytes.

## Evidence and limitations

The original terminal, full stdout/stderr, first output inventory, preparation-only methods and records, and report transport method are retained. The read-only discovery command reported an absent older data directory; that diagnostic remains in source preparation. No constructor or old program was run to recover it. A tool call aborted before dispatch made no mutation and launched no process.

The new report expressly states that it does not independently reverify the earlier prefix process terminal. That original `86dba1` observation and its full evidence remain separate, already preserved input provenance. A consuming proof must bind both stages and their applicable contracts.

No object was loaded or executed. No compiler, target CPU emulator, guest, old decoder, old flags checker, project test or old analyzer was invoked. This packet does not prove caller values, phi transfers, the correctness or completion of f38/f39, memory permissions or physical nonaliasing, return-address validity, CET behavior, asynchronous IRQ/trap behavior, kernel runtime or scheduler correctness. The separate complete-f31 relation and independent flags analysis remain the next obligations.

A success-shaped report alone is insufficient. Use the original exit-zero terminal, complete streams and absence of the authoritative failure marker together. ROOT retains sole authority to update repository refs; this author created immutable blobs only.
