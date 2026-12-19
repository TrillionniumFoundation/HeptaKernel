# Exact ready-helper source and evidence join

This packet links the two complete helper functions in the fixed kernel module to the exact canonical functions used by the original BDD source check, then links those same module functions to the saved decoder result and complete object bytes. It checks identity and restricted byte transformations. **This join does not independently prove machine equivalence.**

The first new join invocation, terminal `9a34df`, exited 0 with empty stderr. Seven complete inputs totaling **1,598,871 bytes** were read before processing and again afterward without change. The BDD checker, decoder, their peer methods, compiler, HIA functions, machine target and guest were not executed.

## Exact source relation

| Canonical function | Canonical function bytes | Module function | Module function bytes | Blocks |
|---|---:|---|---:|---:|
| native_x86_ready_choose_bit_scan | 2,139 | f38 | 2,095 | 9 |
| native_linux_fls64 | 641 | f39 | 626 | 4 |

The only permitted edits are:

1. Change the selector's function declaration name to `f38`.
2. Change its single `call` function literal from `native_linux_fls64` to `f39`.
3. Change the provider's function declaration name to `f39`.

The method performs these exact edits at recorded byte offsets and compares the whole resulting functions to the module slices. It then applies the inverse edits and compares the complete canonical functions again. It records every original and resulting function byte, complete identity, edit offset, header and block identity.

All **13 blocks** are retained in original order. Twelve are byte-identical even before renaming. The remaining block, selector `choose`, differs only by the permitted call-name literal. Arguments, typed results, operations, constants, branch edges, effects and terminators remain in the full byte comparison.

The canonical files and the kernel module have different program profiles and file preludes. The result relates the two selected complete functions; it does not assert equality of their whole files or transfer a whole-program qualification. Computed identities of extracted functions and blocks are present in the report with their source offsets and complete function text; those slices need not exist as separate repository files.

## Original BDD evidence

The complete canonical files are fixed as:

- Selector: `e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c`, 2,291 B.
- Bit-scan provider file: `e14280f013433cae97b001e80c2accbfbb2a4f32`, 2,118 B.

The join reads the entire original CI result `a51d2a31ddbbe18b8474408cce7af961e4fd9cfb` and the entire independent data peer `90771bd2ccd74d88f787095dd9892a747a6d407b`. Both must name exactly those whole canonical inputs and the newly extracted whole selected-function identities.

The peer must bind that exact complete original result, its original method in the transport inventory, and run **50452254202**, job **155672826758**, attempt **1**, head `7239c198d8ac3525be943a883802204e46537c96`. The original declared scope of 64 count namespaces, 2,080 valid count/cursor pairs and all 64-bit masks is retained with the original qualification fields.

This work did not re-fetch the original server API/log records or rerun the original proof engine. Their existing independent data review remains an explicit input. The join does not turn agreement between reports into a second independent BDD proof.

## Decoder and object relation

The full module is `d4de068775008199b30699cd89f756220d5b8f6a`, 85,613 B. The full object is `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`, 73,120 B. The entire decoder record `fb1b5a91459a89ff393b1f25ea70b4e4550a2e6a` must bind that same module, object and both exact module-function identities.

The join also reads the complete object itself. It compares the full 72,470-byte text section identity, the complete 1,998-byte helper interval, and every saved instruction byte span:

| Function | .text interval, end exclusive | Saved instructions |
|---|---|---:|
| f38 | [70373, 71924) | 255 |
| f39 | [71924, 72371) | 73 |

All **328 saved raw instruction spans** match the complete object, with continuous coverage and the original function boundary. This is a byte join using existing records, not a fresh instruction decode or an execution.

## Integer precision and timing metadata

JSON is parsed with Python's exact integers and duplicate-key rejection. The BDD counterexample value 9223372036854775808 and four large decoder immediate values remain exact.

Only three floating numeric tokens are permitted: the original BDD wall time and the peer's two comparison wall times. A dedicated metadata wrapper retains their original token text. They do not enter any source transformation, byte relation or integer comparison. No report is rounded through JavaScript Number and then reserialized.

## Limits and retained originals

The new result status is `EXACT_RENAMED_FUNCTION_AND_EVIDENCE_IDENTITIES_JOINED`. Its positive claim is the exact relationship of sources and evidence identities. Numerical HIA-to-machine semantics, block refinement, canonical u32 invariants, shift/trap obligations, calling conventions, memory and stack preconditions, and runtime behavior remain separately justified obligations.

The full result, original stdout, empty stderr, exact invocation and original terminal are retained. Success requires that terminal and the complete postreads; a saved result file alone is insufficient. The new source-AST and original-output readers are preserved as data methods. The original inputs remain unchanged, and no Git ref was modified by the author.
