# Observed bitmap/time ordinary library build

The explicit seven-target request passed its focused data fixture and built
the complete eight-component provider closure once. ROOT published the
original results in commit `ced2293b119910bac95f12d24e876ed4b7a4e8aa`.
The [summary](summary.json), [original execution](original-execution.json),
[fixture report](fixture-report.json) and [build report](ordinary-report.json)
retain the actual commands, terminal results and full report bytes.

## Actual execution

| Observation | Actual result |
| --- | --- |
| ROOT current read | `4321ee`, exit 0; 35 inputs, preflight report, all 49 recovered qualification files and five tools checked |
| Focused fixture | `ee5766`, exit 0; 51 cases, 17 acceptances, 34 rejections, zero Popen attempts |
| Selected Make | `d74a93`, exit 0; 16 compiler calls, all exit 0, all stderr empty |
| Objects | Eight complete objects; 50,016 bytes; every byte matches its original qualified object |
| Text and metadata | 32,945 text bytes and 9,856 metadata bytes |
| Typed records and relocation | 28 exports, two imports, two PLT32 CALL records |
| Saved-data capture | `acdcde`, exit 0; no candidate invocation |

The requested order was `bitmap-initialize,bitmap-empty-full,bitmap-range-packed,bitmap-copy-complement-packed,bitmap-shift-inplace-packed,bitmap-logic-inplace-words,time-predicates`.
Resolution inserted `find-bit` once before `bitmap-empty-full`. No primary
or scalar inventory component was selected, and no `all` command was run.
The fixture's CLI listing and intercepted selected dispatch attempted no
subprocess. The actual Make request then ran exactly the sixteen compiler
processes recorded above. No GCC, linker, native, guest or bootstrap work
was performed in this ordinary-build campaign.

Both empty/full imports retain `[6,1] -> 1`, effects 10 and contract 1.
Their consumer counts are one each, while provider export counts remain
zero. Their PLT32 offsets are 109 and 282, type 4, addend -4, with E8 opcodes
and four original zero displacement bytes. Result code 5 and effect mask 0
are the only shared type-admission additions. All other type, dependency,
canonical-object and direct-child resource checks retain their original
limits. The single invocation still admits at most ten resolved components
and twenty compiler calls.

## Complete saved-data custody

The [custody report](custody.json) and [before inventory](before-inventory.json)
record all 88 regular files. These comprise all 36 original admission files,
including the preflight report, and 52 files added by the actual fixture/build.
All sixteen complete stdout streams, sixteen complete stderr streams, eight
exact compiler stdin copies, both reports, the common compiler and manifest
copies are retained. All original task files and five primary tools are
unchanged across the complete capture. The capture writes only its fresh
sibling directory.

[originals.tar.gz.b64](originals.tar.gz.b64) is the complete canonical Base64
transport with one final LF. Decoding it yields the 328,827-byte gzip object
`d29f81f0bebe5a21c195dc7fa4cc2da8d1e63765`. Decompression yields a
1,720,320-byte USTAR archive containing 88 regular files and 18 directories.
The archive's computed Git identity is
`bf1cf664e5446d6ff3f568d89834bb0e9513c86e`; raw tar Git creation is not
claimed. All names, header checksums, modes, timestamps, file bytes, padding
and complete zero trailer were checked without extracting any member.

The [independent saved-data result](archive-data-review.json) was produced
by the frozen [reader](verify_saved_archive.js). It also compares the 36
old inputs, all eight complete objects, all retained stdin and streams,
exact 51 fixture outcomes, genuine original compiler counters and all five
tool identities. Nanosecond and large inode decimal tokens are preserved
exactly while parsing observations; USTAR whole-second timestamps use
BigInt integer division. The complete unmodified original JSON remains
available in the archive and execution receipts.

Capture observed 1,794,048 allocated source bytes and 3,137,536 allocated
capture bytes. Its 384 MiB capacity floor, bounded archive copies and
10 MiB reserve passed; 758,857,728 bytes remained available at completion.
These observations are capacity checks, not filesystem quotas or hermetic
host SDK qualification. The original source task is retained unchanged.

## Historical scope

The [frozen source package](../READY.json), [live preflight](../preflight/READY.json)
and original component [qualification binding](../qualification-binding.json)
remain separate evidence. The initial empty/full GCC failure and later
successful object reuse are preserved. Packed adapters retain their exact
length, ownership, error and tail-bit contracts; find helpers use borrowed
pointer/length views. Time predicates retain their LP64 modular and
half-range interpretation. This ordinary build adds no native qualification,
does not replay an old campaign and does not close a whole-Linux acceptance
gate. Full Linux acceptance remains **HOLD**.
