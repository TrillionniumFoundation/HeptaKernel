# Original conditional f12 post-CAS tail result

The new checker `3d9d5f57236b183f8df47764485b3e2c41935919` completed its only first data invocation at original terminal `f73273`, exit 0. Complete stderr is empty. The complete result is `b1026932c2a4bd447191c7f9217ba13bfc9b5d36` (136,276 bytes, SHA256 `29a41ae374869d84586ac6545c29cc356518cae5d5477ee0879e6673a869e07a`).

This is a conditional symbolic relation for 27 instructions and 146 bytes after the single fixed atomic boundary. It does not execute or transfer LOCK CMPXCHG. The written primitive contract, source values at entry, physical separation, normal memory and normal completion are explicit premises.

## What the original result establishes

| Item | Observed result |
|---|---|
| Selected .text intervals | [24887,24993) and [25033,25073) |
| Fixed instruction/data coverage | 27 instructions, 146 bytes, all 28 normal CFG edges |
| q=e symbolic class | 19 instructions, MFENCE 24950, normal logical result 0, RET 24992 |
| q!=e symbolic class | 18 instructions, no MFENCE, normal logical result 66, RET 25072 |
| SETE ZF source | Consumer 24911 from CMP 24908 |
| JE ZF source | Consumer 24934 from TEST 24931 |
| Incoming CAS flags | All six UNKNOWN; none consumed |
| Source layout | 102 declarations, including the excluded invalid variable's slot |
| Refusal controls | All six planned metadata/unknown-flags cases rejected |
| Data custody | Seven inputs totaling 958,650 bytes; complete source/input/output postreads |

The result covers both complementary classes of arbitrary 64-bit q/e values. It does not use numeric sample representatives. The source-derived expected, seen, same and return slots agree with the actual saved fields, including the low-byte SETE and complete MOVZX/EAX normalization. The tail explicitly reads both saved control qwords during LEAVE and RET.

The result is returned through the saved internal result pointer. The checker does not newly qualify a public C ABI. A successful q=e comparison does not by itself promise a normal return: MFENCE and the whole epilogue must also complete normally. No returned shared-cell value or automatic rollback is inferred.

## Original execution and custody

ROOT and L completed whole source, recipe, contract and launch-framing review before the first invocation. L's source peer is `631b1d2d703fdbc8b0fdfb44890efb4203033eba`.

The launch used the exact frozen recipe argv inside an environment cleared to explicit PATH and LC_ALL, with a 60-second KILL timeout. Streams were saved exclusively under umask 077. The original invocation was not repeated.

- Original execution record: `224380175c38253f55e1028e82613c6e6c270f2b`.
- Complete stdout: `6e1269cd8904797cd1e59abb5a80cb2032562c7c`, 970 bytes.
- Complete stderr: `e69de29bb2d1d6434b8b29ae775ad8c2e48c5391`, zero bytes.
- Input/source preflight: original `f1dd34`, exit 0.
- Result-only postread: original `53d5c0`, exit 0.
- Complete report transport: original `34068a`, exit 0; full Git readback equal.

The source-preparation files preserve the earlier AST, fixed-data copies and saved-record inventory as their own observations. The frozen recipe and launch framing retain their pre-run phase. The source contract's planned six controls are fulfilled by the separately preserved original result; those documents are not rewritten to imitate execution evidence.

## Preserved limits

The written primitive contract remains a conditional draft, not runtime admission. The complete caller/helper activation is [P-4432,P+16), including both saved/incoming controls. Actual mapping, permissions, physical nonaliasing, private-state ownership and all original normal-return/platform premises remain required. Padding is not initialized or assigned an invented control role.

The separate pre-LOCK result is not adopted by this checker. A later full conditional composition must bind that original evidence and retain its stronger noninterference assumptions. q describes the atomic event's value; other admitted actors may change the shared cell afterward.

The method's narrow byte-field validation and symbolic equality/low-byte rules are reviewable in the full source. They do not establish general x86 correctness, unconditional caller refinement, scheduler or SMP protocol correctness, target runtime behavior, or Linux completeness. Old methods, decoders, compilers, target objects and guests were not invoked.
