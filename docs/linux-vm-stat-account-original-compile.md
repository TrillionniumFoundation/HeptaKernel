# Original compilation of the two vm_stat_account snapshots

The unchanged views compiler produced both frozen accounting components
successfully. Each profile was compiled twice from the exact original HIA
bytes, with empty PATH, and each pair of complete object outputs was equal.
The original observer ran once and recorded four compiler calls. No linker,
native prelink, source model, emitted subject, provider, library or guest
was invoked in this batch.

The original 77,320-byte report is blob
2dd1d2a53b93b07ad933cfe7603fb403b3207b03, SHA-256
de055254c58f597ad719fa50d5e3b91f5688935c144b62e686480e4556b793ad.
The original observer is 2cfb809c5aafbd2e38b91d5bf56a6edd89afe5d0.
The original compiler SHA-256 remains
58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4.

## Original objects

| Explicit profile | Original object Git identity | Object bytes | Text bytes | ABI bytes |
| --- | --- | ---: | ---: | ---: |
| shadow disabled | e33fb50c8ddb60a22c1addafadc5fda410b2b55b | 7,096 | 5,970 | 352 |
| shadow enabled | 3172be28bdb668884edf4176d6b2971aaca3bf3f | 7,096 | 5,970 | 352 |

Each object is a canonical ELF64 x86-64 ET_REL object with eight sections,
three symbols, exactly one global function and no imports or relocations.
The sole public wrapper occupies text bytes 5889 through 5969 inclusive,
a span of 81 bytes. Complete text is preserved without alteration.

The full HIALVW01 record has parameters [readbuf, mutbuf] represented by
type codes [6, 7], u32 result code 3, effects mask 14 and contract 1.
The public signature occupies four machine argument words. The metadata
contains zero external call sites; this does not erase the twelve local
source calls in each five-function HIA component.

The disabled and enabled profiles are explicit source configurations.
Compilation does not establish that either profile matches a running
kernel's configuration.

## Independent byte review and retention

The independent file-only review is blob
b69323ee57dcea5143f225110e3cf474b8031309, SHA-256
c84b2be9ef83a34fc2668c4e5a971fbdfc9afa46a8d1338e52ff829918eae8ca.
It read 197 paths and compared all selected bytes and file modes again
before writing its result. It imported no project module and executed
none of the original observation functions.

The checks covered all 47 source inputs, all 43 files in the original
compiler directory, all 101 original artifacts, the original report,
all four stdout/stderr pairs, and the parent process's saved evidence.
An independent struct-based reconstruction compared every byte of each
ELF header, section table, symbol table, string table, alignment gap,
metadata record and text-bearing object. Both complete compiler stdout
pairs were compared directly with their preserved original objects.

The original parent copied all 102 output files, including report.json,
from the original temporary output directory into a persistent workspace
immediately after completion. Its receipt records full before/copy/after
byte and mode equality. The independent review compared the complete
persistent copy against both that receipt and the original observer's
artifact inventory.

The archive in this batch retains every selected original input and
output as bytes, with deduplication only in archive storage. Original JSON
has not been reserialized. Base64 copies of both original objects are
also included for direct recovery of the same bytes. The archive custody
file lists the original file paths, modes, byte counts and complete
SHA-256 and Git identities.

## Qualification boundary

This is original compilation and complete byte-binding evidence.
The prior bounded source-model report is an input premise read as data;
the source model was not rerun here.

Neither object was linked or called in this batch. Machine semantics,
component stack bounds, caller disjointness, atomic or volatile publication,
live MM or counter authority, runtime activation and full Linux behavior
remain unqualified by this evidence. This batch does not append an object
to the default runtime. Full Linux acceptance remains HOLD.
