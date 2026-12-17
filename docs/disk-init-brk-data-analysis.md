# Brk data admission: original 94-object analysis image

## Observed result

The fixed graph containing the inactive brk DATA admission source was linked successfully once with the original, hash-bound GNU linker. An independent reader then checked the complete existing report, image, objects, snapshots and command streams. It did not repeat the linker invocation or execute any generated code.

This is a static object, interface and image binding result. Runtime activation, assembly caller arguments, current-task authority, physical provider effects, the complete caller stack, architectural return and full Linux acceptance remain unqualified.

| Item | Observed value |
| --- | ---: |
| Previous graph | 93 objects |
| Previous objects retained byte for byte | 92 |
| Previous VM object retained as a retired input | 1 |
| Added original compiler objects | 2 |
| Resulting graph | 94 objects |
| Unique function exports | 104 |
| Import metadata records | 93 |
| External direct CALL relocations | 130 |
| Relocated operand bytes | 520 |
| Actual new linker invocations | 1 |
| New compiler, subject, provider, prelink, library or guest invocations | 0 |

The replacement VM object exports the five earlier entries and the new `native_disk_init_brk_data_syscall` entry. It retains 11 import records and 19 external CALL sites. The additional ordinary object exports `native_disk_init_brk_data_admission`, with no imports or external relocations. The existing route remains available; this image does not establish that an active caller uses the new admission entry.

## Exact inputs and identities

| Material | Git blob | Bytes |
| --- | --- | ---: |
| Original 93-object graph report | `c140d5e6b928fa726736ddadf205995e23432ba4` | 359,770 |
| Original four-compiler receipt | `473d0e45b409c95a9ae62451f437532706fab8fa` | 186,098 |
| Original replacement VM object | `bd0954740f63be5c23dab2ccdba4771d3fd6af10` | 166,520 |
| Original ordinary admission object | `d5d2bc873c051019d4a66261ae1205dcbeb369e1` | 18,360 |
| Executed analysis adapter | `5202d302fc067d7e3f920b97fa3d242ed3ca69b9` | 18,995 |
| Original analysis report | `5b97090b9414ad6a9d82cdceabfa10a0532afb3b` | 375,103 |
| Complete linked image identity | `c332645e7c3add748f8510090d72674df982d8e2` | 2,503,400 |
| Independent actual-image review | `300ddeddd957f19c8a13a8aa4dd7491489af00a5` | 67,169 |

The image SHA256 is `d244d1d1bb50e16ddc46eb1d134fb51fb448a78d7af302feb4ddda3324629a12`. The binary is preserved inside the custody archive; its computed Git identity does not imply that a separate executable Git blob was published.

The original linker path is `/usr/bin/x86_64-linux-gnu-ld.bfd`, SHA256 `d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b`. Its full bytes are retained as a nonexecutable input snapshot. The single recorded command uses `-shared --no-undefined -Bsymbolic -z noexecstack -e 0`, an empty `PATH`, `LC_ALL=C` and a 60-second timeout. The original command receipt records exit zero; both original linker streams are empty and preserved.

The unchanged pure ELF and metadata readers are selected from fixed source bytes. The adapter does not import the original runtime builder or call a native prelink gate. The original four metadata profile mappings and three terminal byte/signature mappings remain unchanged.

## Complete linked-byte checks

The linked `.text` is 2,424,255 bytes, SHA256 `6d09bce28178bd1e1fe27de44e1024c6acd257aed3b6cfff7d14519bdf9e14dd`. Each object's base address is independently derived from every exported symbol. All 94 original text spans are compared in full after applying only the 130 declared four-byte CALL operands. Each original relocation has an `E8` opcode, a zero operand, the original `R_X86_64_PLT32` type and addend `-4`.

For a relocation operand at linked address `P` and a target symbol at `S`, the required signed displacement is `S - 4 - P`. The independent reader also decodes the actual linked operand and checks that adding it to the address after the operand reaches the same `S`. All 130 target and operand records match the original report.

The complete `.symtab` and `.dynsym` each bind the same 104 function exports, with the exact expected address and size. All 93 import signatures match their original typed provider or fixed terminal signature. No named undefined symbol, weak symbol or remaining relocation is present in the actual image.

The four linked metadata sections equal the original sections concatenated in the original object order:

| Section | Bytes | SHA256 |
| --- | ---: | --- |
| `.hia.abi` | 47,168 | `bf84129133a595a1aba244ec558799e6e18c5be09c8cfcc3b872c81cb67380cd` |
| `.hia.vabi` | 5,472 | `47f62f8616b708d56e947e859d3e7ae215d959b9548aec72684f35226e598d04` |
| `.hia.uabi` | 6,752 | `2ff312b3379a931dfceaf13b88d57f6586f8fec148e4ad9e8db853a7c8f36e0b` |
| `.hia.aabi` | 672 | `19c623f4b421b8d56b4ea7b5bd0b18c38acde1a6138bba8024053d32a2c864ba` |

The 83 linker alignment gaps contain 695 bytes in total. Their complete bytes are recorded. Their instruction semantics are not proved.

The actual image is `ET_DYN` with entry zero and file mode `0600`. Its GNU stack is nonexecutable; it has no interpreter header, writable executable load segment, dynamic library dependency or initializer/finalizer hook. These are file observations, not execution evidence.

## Custody and independent review

The original run directory contains 105 files: 104 recorded artifacts plus its original report. The report binds 101 original inputs and seven full-byte input snapshots, including the retired VM object. Every original input's content is present among the saved artifacts.

The independent actual-image reader checked 213 file identities and reread each complete file before recording PASS. The earlier source/input review is preserved under blob `42c7b0659177f7568a2df4b99c593921b3dcd389`; its manifest is `1f659cfaef33a9002c6efa371cc7a86fd863414b`.

The custody archive uses the unchanged generic file exporter. Duplicate content is stored once under `raw/<sha256>`; `custody.json` binds every original logical path, original mode and full byte identity to a regular archive member. Original JSON is retained without parse-and-reserialize replacement. Archive parts contain at most 384 KiB of raw archive bytes, encoded as base64 with one final LF. Reconstruction, full archive identity and every member's bytes are checked before delivery.

The raw analysis report, actual source, independent reviews and custody metadata are also available as ordinary repository files. The archive contains all original objects, the image, command streams, input snapshots, source review history and the independent reader's retained first failed attempt.

## Preserved corrections and absent originals

The unexecuted first adapter draft had known identity `f88b55eb7c3dde812d36bee3c8fa977993cada92`. Its original file was not retained or uploaded. It is not reconstructed. The source review records two concrete findings: the extracted metadata function needed `re`, and copied input snapshots needed a final comparison with their original raw bytes. Both were fixed before the only linker invocation. The final `5202d302` source is fully preserved.

The first independent data reader compared import lists using the alphabetic order of parsed JSON dictionaries. The original report's import list instead preserves original ELF metadata declaration order. The 93 complete keyed rows already agreed. The reader was corrected to use the independently parsed original ELF declaration order while retaining the exact complete-list comparison. The failed reader, its streams and a precise failure explanation are retained separately. Neither independent reader invocation called a linker, compiler, interpreter for HIA, subject or provider.

No original outer Python stdout/stderr files were retained. The parent reported exit zero, but this custody record does not fabricate an original outer receipt. The original internal linker command, its actual two streams and the complete raw analysis report are preserved.

## Qualification boundary

The brk DATA gate's 739-call source-model evidence is separately attributed to its original driver. It is not a native execution receipt for this image. The new mlock admission work, active routing changes, whole caller and callback stack obligations, live policy ownership, platform address selection, physical allocation and page publication remain separate work.

The terminal byte provenance is exactly the fixed parent graph's provenance. Its explicit limitations, including the zero provider's pre-rename original object not being reread in that parent qualification, remain in the record. No fixed metadata gate, compiler lock or capacity was changed. Full Linux acceptance remains **HOLD**.
