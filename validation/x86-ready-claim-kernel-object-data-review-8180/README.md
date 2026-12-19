# Fixed ready-claim kernel object: independent data review

Status: **PASS_FIXED_COMPLETE_OBJECT_DATA_ONLY**.

This packet records one new read-only inspection of the completed `kernel-object-01` outputs. The reviewer did not invoke the constructor, either compiler, any emitted object, an old project method, a native owner, or a guest. The original compiler pair was not replayed.

## Bound originals

- Kernel HIA source: `src/x86_native_ready_claim.hepta`, 7,333 B, Git `e84c5d490e0d556a386af425a5f10414087d9bba`.
- Original observer: 16,788 B, Git `627578352368a4fd7f0323ce3b5db314c467f3b7`.
- Both complete original objects: 6,888 B, Git `d8eb355b2765c7e75adc8c05d31382f3b6e037a7`, SHA256 `2f41d884c90b644b3eb519d2d1690595e4df32a786e407a4c7f650d0ac9580c7`.
- Complete text: 6,203 B, SHA256 `adb2655bf15b79248bea9ad5caa117307d2128813190e1c0bcdc1ee949c1e4e4`.
- Original outer terminal: `9afe77`, exit 0; its retained complete stdout/stderr identities, two child commands, spec, source, compiler, observer and report were cross-checked. The compiler input equals both newly built compiler outputs in full.
- Independent inspection terminal: `ee7b54`, exit 0, empty complete stderr. The actual method, result, original tool terminal and empty stderr are retained here.

## Checks performed

The independent method read and reread every listed input without changing its bytes or mode. Its layout criteria come from the fixed original generator `5a509c2592420c6fcb869be2dc41da2e1630a419` and exports writer `59d0e454e7c562d962b821b5417b03de64dfaa0b`, which were also read in full and identity-checked.

All ELF header fields, seven complete section rows, four complete symbols, exact symbol/section strings, and ten padding bytes match that producer profile. Every nontext byte is accounted for. The text is nonwritable and executable by its section flags; the empty `.note.GNU-stack` has no executable flag. This is a file-level marker, not an observed runtime stack mapping.

The two exported wrappers are `f0` at text offset 6055, length 79, and `f1` at 6134, length 69. Their entire bytes match an independent reconstruction of the fixed scalar-export encoding for four and three u64 parameters respectively.

A bounded sequential decoder consumes all 6,203 text bytes as 1,025 instructions. It rejects unsupported encodings rather than looking for arbitrary 0xE8 bytes. The four decoded direct calls are:

| Call offset | Target offset | Source-consistent role |
|---:|---:|---|
| 3009 | 4057 | internal f0 to f2 |
| 5448 | 5608 | internal f2 to f3 |
| 6120 | 2011 | exported f0 wrapper to internal f0 |
| 6189 | 0 | exported f1 wrapper to internal f1 |

All 73 decoded branches land on instruction boundaries within their containing function. The four body entries are f1=0, f0=2011, f2=4057, f3=5608. f2/f3 are not global symbols. The two locked cmpxchg64 encodings and single mfence encoding are confined to the f0 body. There are no relocation records or undefined symbols.

## Limits

This is a fixed-artifact ELF/byte-layout and determinable control-target review. The small decoder is not a general x86 decoder, emulator or whole-program semantic proof. The private-function association is consistent with the fixed source order, explicit calls and full wrapper bytes; it does not replace an independent complete source-to-machine proof.

The source effects and ABI remain distinct: f0 takes four u64 parameters and declares privilege/atomic/read/write/trap; f1 takes three u64 parameters and declares trap. No object loading, native execution, guest validation, ownership-state validation or default-path promotion is claimed. No arbitrary future object is admitted by this result.
