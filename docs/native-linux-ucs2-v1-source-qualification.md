# Linux UCS-2 source qualification

The five HIA exports for `ucs2_strnlen`, `ucs2_strlen`, `ucs2_strsize`, `ucs2_utf8size` and `ucs2_as_utf8` passed the actual typed-source campaign. This completes the source stage of the frozen [preparation](native-linux-ucs2-v1.md).

## Fixed implementation and actual results

The complete Linux source is fixed to commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The HIA module contains 7 functions, 43 blocks and 233 interpreted instructions, including two private helpers. Its identity is **15,311 bytes / SHA-256 `4f6b4cbaa26d48dcd82c91b82d68b6d478d47c50db97313ff5f4c6d97cbf6f51`**.

| Actual stage | Process | Result |
| --- | --- | --- |
| Author and structural checks | `1a2c52e0a4c-49c7-1cfb6` | exit 0; 28 malformed-source refusals, including 20 independent typed-parser refusals; complete stdout 1,098 bytes / stderr 0 |
| Typed-source campaign | `1a2c52f3bd4-49c7-1cfd0` | exit 0; 3,163 attempts and 3,163 completed returns; complete stdout 1,265 bytes / stderr 0 |

The campaign comprises **3,152 ordinary calls, 3 incorrect-template calls and 8 calls on the same Python allocations**. Two explicit caller updates give 6,328 call/update events. The independent model checks all 29 hand-authored literals and all 65,535 nonzero code units for UTF-8 width and per-unit round trips. Those model checks are distinct from the 3,163 HIA source calls.

Root read the full 14-file preparation and checked the HIA, original functions, author, independent model and interpreter. The preparation author separately reread the frozen module and all literals; its record identifies this authorship. The four typed-parser definitions and instruction-dispatch core were compared byte for byte with their retained donors.

## Observed per-call maxima

| Export suffix | Instructions | Byte loads | Byte stores | Call depth |
| --- | ---: | ---: | ---: | ---: |
| as_utf8 | 91109 | 4094 | 3070 | 3 |
| strlen | 65 | 4 | 0 | 3 |
| strnlen | 136 | 10 | 0 | 3 |
| strsize | 143 | 10 | 0 | 3 |
| utf8size | 31744 | 2048 | 0 | 2 |

These observed maxima are distinct from symbolic bounds. Every load retains a root tag, full 64-bit relative offset and byte value in a 10-byte record. Ordered stores retain their before/after bytes and preceding load ordinal. The campaign reconstructs complete roots, checks enclosing bytes and source immutability, and verifies actual Python allocation identities across reuse. It retains 1,138 distinct lossless load traces totaling 73,157 compressed bytes.

## Behavior checked

View metadata is checked before access. Source byte lengths must be even and no greater than INT64_MAX; conversion also requires the full raw maximum to fit the destination. A missing required unit returns the exact u64 adapter value `18446744073709551360` before any destination store. There is no arbitrary small source-length cap.

Conversion completes its bounded source scan before writing, emits only complete 1/2/3-byte encodings, returns bytes written, and stores a trailing zero only when capacity remains. Surrogate code units remain separate, including a six-byte surrogate pair. The original unsigned-int conversion cursor wraps at 32 bits; the large-domain wrap example remains an algebraic, unexecuted witness.

Three incorrect templates produced their exact distinct counterexamples: strsize returned 2 instead of 4; the wrong boundary encoded U+0800 as `c08000`; and final termination wrote `01` instead of `00`. Correct calls matched the independent model's return, whole-root bytes and ordered stores.

## Retained evidence

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| [Author report](../validation/linux-ucs2-v1-author-check-r1.json) | 34,103 | `3aaa90fc34c07ebc4881d94485a3fc60af724ba982a4cb8fb3037e660ff0dbaf` |
| [Source report](../validation/linux-ucs2-v1-source-evaluation-r1.json) | 15,335 | `c2ba4660c3bcc8151a3543f9dc5692733066494adeb31a15bf1e207ec1cacdb6` |
| [Source preflight](../validation/linux-ucs2-v1-source-preflight-r1.json) | 46,372 | `b764d5e52111c5c286362afc422d88324a4b36ed6ec1ee7d79d74755d317a04c` |
| [Root static review](../validation/linux-ucs2-v1-root-static-source-review-r1.json) | 7,131 | `1fdaadec1142a3eb6c807ec4e22f2a919a128209056c1a577220a1a2d80fa4b8` |
| [Preparation-author literal review](../validation/linux-ucs2-v1-producer-literal-review-r1.json) | 22,584 | `5b8110ae96d6641f61186854861356f41d5a792c409e3a6505e0ec9e16a486e9` |

The remote source journal is 722,319 bytes / SHA-256 `692c4ad5128281e13779e2c6fe3b589bf10afc259143c5d12d1bcb6fc7a629e8`. The event journal is 761,699 bytes / SHA-256 `15d40c56a6d8511a2790a2320e71e657c1c0b805d29f58c87977853f53819065`. Full original process requests, launches, terminal states and streams are retained in `ucs2-v1/terminal-provenance/root-source-stages-acquisition-r1.json` (639,788 bytes / SHA-256 `35f4d72e36287add72013d6d5a524ba28394c212b9283b76cf5d6b93b3f3ce0f`). Original report UTF-8 is preserved, including large integer lexemes.

## Remaining stages

This campaign performed zero compiler, native-subject, original-C, subject-library or guest calls. Machine stack usage and native qualification remain pending. The default kernel runtime and full-Linux acceptance gates are unchanged. The fixed original's `ucs2_strncmp` and `ucs2_strscpy` remain outside this five-export module.

The preparation's missing upstream KUnit path and controller-loss gaps remain part of the recorded history. Full fixed source bytes were recovered and checked; missing original MCP envelopes were not reconstructed. All separately stopped workflows remain stopped.
