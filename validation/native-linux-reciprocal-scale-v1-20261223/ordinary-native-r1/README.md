# Reciprocal scale: ordinary native qualification

The supplied-value HIA `reciprocal_scale` export passed its original PREP, BUILD, HOST and SAVED stages. All **8,097 native calls** returned their expected values. This record follows the published SOURCE20 component and 16-control adapter qualification.

## Machine result

Two subject compilations produced identical 1,376-byte objects. The shared object preserves all 271 executable bytes and the 352-byte single-export ABI metadata. Root inspected the complete ELF and all 50 saved decoder rows; the subject has no imports, call relocations, dynamic dependencies or initialization callbacks. The unchanged stack policy requires 6,640 bytes within its fixed 65,536-byte allocation.

HOST loaded the sealed subject library once. Root recomputed every original scalar result with exact integer arithmetic:

`((rawA & 0xffffffff) * (rawB & 0xffffffff)) >> 32`

The campaign includes 256 boundary, 4,096 high-word Cartesian, 480 power, 193 threshold, 2,048 raw-pair and 1,024 paired-alias cases. All 16,194 input arguments retain their original u64 values; 5,632 arguments carry high bits. Both the independent reviewer and root checked all 16,194 started/returned events against the 8,097 observations. SAVED rechecked every record with zero new compiler, decoder, library-load or subject-call events. Original HOST report and stream sizes, full hashes, modes and version tokens stayed unchanged.

## Review and complete evidence

| Stage | Actual process | Root checks | Original evidence |
| --- | --- | ---: | --- |
| PREP | `1a2a8a976e2-d253-1db9e` | 157 | 17 originals / 1,269,755 bytes; 100 sources, 52 AST modules, 101 import edges and nine tools |
| BUILD | `1a2a8cb95e7-d253-1dff8` | 197 | 43 originals / 767,004 bytes, including 28 machine artifacts |
| HOST | `1a2a8f21779-d253-1e4ad` | 40, plus 10 final journal checks | 15 small originals / 48,531 bytes plus both complete raw streams |
| SAVED | `1a2a914e29d-d253-1e9b9` | 49 | 15 originals / 47,233 bytes and unchanged HOST output identities |

Every process exited zero with complete stdout/stderr. Stage check counts are separate reviews and may cover related invariants. The [root final review](root-final-review.json), individual stage records, original object/library artifacts, [exact observations](host-r1/observations.jsonl) and [exact journal](host-r1/journal.jsonl) are mapped by [root-row-map.json](root-row-map.json). Both original raw bodies are fully published: 1,672,448 observation bytes plus 2,237,135 journal bytes. Root fetched and checked both complete bodies. The [root journal review](root-journal-review.json) supplements the earlier delegated pairing review.

Private operational records remain private. Public projections identify themselves and preserve original numeric tokens. Original private mode0600 is recorded separately from public Git mode100644. Historical lost private-write acknowledgments remain explicit; the full bytes were recovered without repeating unknown writes. Frozen candidate and per-stage release documents retain their historical wording.

The isolated qualified runner is archived under `qualification-source/` with its original parent and whole-position inverse. All 153 previously published input bindings and the current shared runner remain exact. This checkpoint qualifies the ordinary component. Default runtime integration, guest behavior and the 659 source-family, 422 syscall and 17 whole-system obligations retain their existing open states.
