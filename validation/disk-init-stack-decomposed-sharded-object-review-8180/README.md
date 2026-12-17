# Independent review of the four original compiler outputs

The saved outputs from run 50043118057, job 154270138553, commit af77c9fd405e010ddf72ae9de3154b0a1ff191a7 pass the independent object-byte review. The official run, its single job and all eleven steps completed successfully. The immutable original observer report is d00dc270a9af9c62ed29e4cbe088c574f2ddc33f.

| Object | Whole ELF bytes | Text bytes | Metadata bytes | Exports | Imports | External CALL relocations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| ordinary | 41,088 | 39,986 | 352 | 1 | 0 | 0 |
| vm | 199,848 | 191,938 | 5,792 | 7 | 11 | 19 |

The ordinary object is 0e5993ae6a5dd254ad448033d27950a76d0ffd3e. The VM object is 4791c7bc528da12fed170151207728d41cbafb51. The review records their complete SHA-256 identities and all section, symbol, metadata and relocation observations.

The independent JavaScript data reader reconstructs every non-text ELF byte from the fixed ABI layout and copies the complete original text bytes without decoding or executing instructions. The resulting whole ELF bytes equal each original object. All VM relocations are direct E8 operands with type R_X86_64_PLT32 and addend -4; the target sequence equals the nineteen external calls in the frozen source. Both configurations retain their original metadata contracts, effects, source signatures and compiler profiles.

Each configuration has exactly two successful original compiler calls, with a sole fixed compiler path, an empty PATH, LC_ALL=C and a 120-second limit. Each complete stdout pair equals its original.o. The four stderr files are empty. This review did not run a compiler, linker, original Python helper, HIA parser or model, object, provider, library or guest.

## Evidence custody

The reviewer read all fifty-seven fixed source files and both unique object payloads. It also recovered and checked the complete retained six-megabyte toolchain archive: 262 regular members, 698 logical files, including all forty-three ordinary and 555 VM toolchain files. Their original byte identities equal the actual compiler input inventories.

The separate immutable root recovery receipts prove full reading of the actual 136,520,273-byte ZIP and its eighteen nested archives. This reviewer independently compared every canonical member, all 841 observer inputs, all 73 saved copies, source aliases and original modes against those receipts and the original parent. It did not download that complete ZIP a second time. The parent retains its original LOCAL_COMPILER_CHECKS_PASS status and pre-transport custody flag. The official API result and later recovery receipts are separate evidence.

There are 987 canonical files including the parent, 1,003 logical roles, and 118,441,042 canonical payload bytes. The original per-archive 96-member, 64 MiB member, 128 MiB archive/global payload and 24 MiB encoded-log limits remain unchanged. Seven hidden workflow copies are preserved within the complete nested archives.

## Remaining scope

This is an actual saved-object/ABI review for binding the two replacements in the separately reviewed 98-object analysis graph. It is not a stack bound, instruction-semantic equivalence, native-prelink, boot, MM/CPU authority or runtime qualification. No graph or linker was run. The old failed union parent and old single-process timeout remain unchanged. Full Linux acceptance remains HOLD.

The observations retain one corrected independent-reviewer expectation: the parent archive-limit field is a complete limit map, rather than a Boolean. All five actual limit fields were subsequently compared exactly; original evidence was never modified.
