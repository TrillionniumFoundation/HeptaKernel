# Fixed f38/f39 x86 byte decode

This packet preserves the first run of a new, restricted data decoder. It reads the fixed new stack object, the complete saved old disassembly and the complete adopted HIA source. The original decoder terminal `558e52` exited 0; its stderr is empty. No object, generated instruction, HIA function, old project method, compiler, guest or CPU emulator was executed.

## Observed result

The decoder independently covered text offsets 70373 through 72370: 1,998 bytes and 328 instructions. f38 contains 255 instructions and f39 contains 73. It derived lengths and operands directly from raw bytes before parsing the saved listing. Every derived address, raw instruction, length, mnemonic, normalized operand and numeric control target matched the corresponding saved listing row.

All 3 complete input identities and the method source were read again after the checks and remained equal. The full JSON result retains all 328 records and all 328 original listing lines, so later review can inspect the exact relation.

The check also accepted 13 selected encoding controls and rejected 14 malformed or unsupported encodings. Removing the last byte from each of the 328 actual instructions caused refusal. Three listing controls cover mixed register widths and changes in a branch target or register width. These are parser/data checks, not instruction execution or HIA test cases.

## Decoder boundary

This is a deliberately restricted 64-bit decoding profile. It accepts either no prefix or a single 0x48 REX.W prefix. Other REX values, legacy prefixes, duplicate prefixes, unrecognized opcodes and unsupported group extensions are refused. It handles the observed opcode families and parses their ModRM, SIB, signed displacement, immediate and relative-control fields independently.

Instruction operands use semantic destination/lhs-first order. Register records include parent register, bit width, bit offset and the consequences of a write; memory records include address width, base, index, scale, displacement and access direction. LEA records an address computation. The two stack-probe MOV instructions retain real memory reads. Branch and call targets are calculated from signed displacement plus the independently decoded next instruction offset.

The control-flow join verifies instruction-boundary targets, confines non-call branches to the original function, and identifies the sole f38-to-f39 direct call. A CALL continuation is explicitly conditional on normal return. The decoder does not prove reachability, trap unreachability, memory validity, a callee summary, or return preservation.

## ISA annotations and references

The register-width annotations follow [Intel SDM Volume 1, section 3.4.1.1](https://www.intel.com/content/dam/develop/external/us/en/documents-tps/253665-sdm-vol-11.pdf). In particular, the 32-bit write at 0x11a56 is retained as a zeroing of the upper half of RAX, while a SETcc byte write preserves the other bits. This distinction is necessary to review the later full-width spill.

Encoding and control-transfer fields follow [Intel SDM Volume 2A, chapter 2 and instruction entries](https://www.intel.com/content/dam/www/public/us/en/documents/manuals/64-ia-32-architectures-software-developer-vol-2a-manual.pdf). The implementation keeps signed displacement and immediate encodings as well as their effective operand values.

[Intel SDM Volume 2B](https://cdrdv2-public.intel.com/782151/253667-sdm-vol-2b.pdf) supplies the MOVZX, SETcc and shift reference points. Shift flags are described conditionally on the masked count; undefined flag values are not invented. The source-level checked-shift guards and UD2 paths still require a separate proof. The annotations describe normal near-call/return effects; platform shadow-stack behavior and asynchronous events are outside this model.

## What this establishes

The status `FIXED_BYTE_DECODE_AND_LISTING_JOIN_PASS` records a complete fixed-data relation produced by this implementation. Agreement with a retained disassembly is a second source of decoding evidence. It is not a proof that either tool is universally correct, a compiler-correctness theorem, or a completed source-to-machine semantic proof.

The HIA block mapping, parallel edge copies, f39 loop induction, canonical u32 return, checked-shift trap unreachability, actual caller-vector nonaliasing and memory lifetime remain separate obligations. This packet does not change caller CAS/concurrency, stack runtime, guest, scheduler or full-kernel qualification. The previously stopped execution paths remain stopped.

## Original records and reproduction scope

`original-execution.json` binds the exact original invocation, terminal, complete stdout/stderr and complete report. `initial-inventory-read.json` retains the earlier whole-input read and all 328 saved raw rows; `source-ast-review.py` is only the small syntax/identity reader. The decoder method is newly authored and imports only Python standard-library modules.

The original invocation was `python3 -I -S -B` with the three paths in `input-manifest.json` and a fresh `data-01` output directory. It has already run once. This publication does not request replay. A later reader must retain terminal failure and a failure marker as authoritative over a pre-existing success file.
