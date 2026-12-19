# Fixed f12 suffix: original data decoding observation

The frozen decoder `c225159382f26028c93b974d06a973c92960ded1` completed its first new data-only invocation with original terminal `26e5b0`, exit 0. Its complete stderr is empty. The report is `41bd52e64be6e57bed3a7c5638d7fb197ed90bf8` (780,468 bytes, SHA256 `0ea56972e318a3508401393cdd98e06a5ff7fea05e5306aa167fa2d2b1053861`).

This result covers the raw encoding, operand fields and declared control-flow boundaries of the fixed f12 suffix. It does not establish HIA refinement, physical atomicity, memory ordering, concurrent behavior, a working scheduler or Linux completeness.

## Exact scope and observed result

| Item | Original observation |
|---|---|
| New suffix | .text [23664,25073), 1,409 bytes, 231 instructions |
| Prior prefix joined as saved data | [22013,23664), 274 instructions |
| Combined complete f12 raw interval | [22013,25073), 3,060 bytes, 505 instructions |
| Newly recorded suffix CFG | 239 distinct edges |
| Incoming saved edges | Four edges, entering 23664 or 24993 |
| RET instructions | 24992, 25032, 25072 |
| UD2 instructions | 24490, 24762, 24794, 24866 |
| Finite refusal controls | 249: 231 final-byte truncations, 14 narrow encoding refusals, three listing refusals, one branch-interior refusal |
| Whole fixed inputs | Seven files, 4,644,892 bytes; all read and read again |
| Original execution | One new decoder invocation; no old method, compiler, object load or target invocation |

Raw instruction lengths and fields are decoded before reading saved disassembly mnemonic/operand fields. Each new instruction is then independently compared with its retained listing row. The complete old listing covers 72,470 text bytes; the report explicitly accounts for the three previously recorded CALL rel32 replacements, all outside this suffix. The original 274 prefix rows and 505-row callsite record are inputs, not programs.

`recipe.json` remains the frozen pre-run recipe. Its source-not-run phase and zero planned-control execution count describe the time at which that recipe was frozen. The successful observation is separately recorded in `original-executions.json`, the complete streams and the actual report.

## Narrow encoding additions

| Offset | Bytes | Decoded fields |
|---:|---|---|
| 24516 | `48 31 c8` | RAX xor RCX into RAX, 64-bit operands |
| 24861 | `f6 c2 07` | TEST DL,7; RDX bits [0,8), immediate encoded/operation width 8 |
| 24864 | `74 02` | JE with signed rel8 displacement, target 24868 |
| 24882 | `f0 48 0f b1 0a` | LOCK CMPXCHG qword [RDX],RCX; explicit conditional read/write RAX |
| 24950 | `0f ae f0` | MFENCE, no GPR or flags write |

The decoder accepts only the listed LOCK memory form. Its legacy prefix is [`f0`], the operand size is 64, and implicit RAX has bit offset zero and conditional read/write access. TEST has no REX prefix; it cannot silently select a different high/low byte register. Unsupported encodings are refused even when an encoding could be legal outside this deliberately narrow profile.

XOR and byte TEST annotations clear CF/OF, define SF/ZF/PF from the logical result and leave AF undefined. CMPXCHG annotations identify the comparison flags and conditional accumulator access. MFENCE preserves flags. These are architectural field annotations; the program neither performs these instructions nor proves their physical effects. Edges leaving CMPXCHG and MFENCE explicitly require normal instruction completion. Alignment, normal accessible memory, feature availability, aliasing and asynchronous effects are separate obligations. MFENCE is not presented as instruction-stream serialization.

## Data custody and source derivation

The old temporary directory vanished during an environment reset. New inputs were recovered only as data. ROOT restored the complete object/source from the already preserved archive; this packet records the independent data copy `97492d` and full fixed-input preflight `d35d30`. No archived compiler, producer or old checker was used.

The source relation contains twelve complete before/after chunks with exact forward and inverse full-file equality against the frozen f31 suffix decoder `6a521ac96722ef354d09f2fbe154b505fe611ce3`. Twenty complete definitions remain byte-identical; ten are changed and one saved-data binding helper is added. The inherited source was only read as data. The earlier source AST check `eb5ecf` did not invoke either decoder.

The pre-reset source-preparation observation `76f8b9` is retained in full. It inventoried saved bytes and listing rows; it was not an instruction decoder run. Actual result readback `7e0786` checked the report/stream relation and all complete input identities. Four bounded result transport reads retained the complete report without parsing 64-bit integer fields through JavaScript Number. The report was stored in Git and fetched in full with exact string equality.

## Scope of the evidence

The old prefix's successful original terminal is not reverified inside this decoder. That earlier original evidence remains separately preserved. This packet binds the complete frozen prefix bytes and its producer identity, while preserving the explicit `prior_execution_or_terminal_reverified_here: false` field. Do not treat a saved PASS-shaped file or an absent failure marker as a substitute for a successful original process terminal and complete stderr.

Inputs containing integer JSON fields are parsed with exact Python integers. Duplicate keys and nonfinite values are rejected. Floating timing tokens are retained as uninterpreted tagged values; they are not treated as semantic integers.

The new report does not initialize incoming registers, flags or memory at suffix entry. The continuation after the preceding f38 CALL requires a separate, correctly instantiated callee contract. Full f12 branch/value correspondence, valid RET control words, normal memory, physical aliases, IRQ/trap/CET behavior and CAS/fence effects remain outside this result. R's independently authored boundary relation may consume these exact decoded fields; it must establish its own value and boundary premises.

The independent source review by L is `2a87f6489c7e8b0b47df3db3c418a3fb00f8642d`. ROOT and L both completed source review before this first invocation. The review does not count as a second decoder run or an independent semantic proof engine.

## Primary ISA references

The independent source review records Intel SDM revision 093, September 2026:

- CMPXCHG: Volume 2A, printed 3-194–3-195, [PDF pages 312–313](https://cdrdv2-public.intel.com/929353/253666-093-sdm-vol-2a.pdf#page=312).
- LOCK: Volume 2A, printed 3-565, [PDF page 683](https://cdrdv2-public.intel.com/929353/253666-093-sdm-vol-2a.pdf#page=683).
- MFENCE: Volume 2B, printed 4-15, [PDF page 23](https://cdrdv2-public.intel.com/929354/253667-093-sdm-vol-2b.pdf#page=23).
- XOR: Volume 2D, printed 6-40–6-41, [PDF pages 43–44](https://cdrdv2-public.intel.com/929356/334569-093-sdm-vol-2d.pdf#page=43).

All artifacts here are immutable data/source evidence. ROOT alone publishes repository refs. Earlier stopped execution paths remain stopped.
