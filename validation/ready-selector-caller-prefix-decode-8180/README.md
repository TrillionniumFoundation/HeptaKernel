# Three ready-selector caller prefixes: restricted byte/data decode

This packet records one new pure-data invocation of `tools/decode_ready_caller_prefixes.py`. Its six fixed inputs are the current stack object, HIA source, complete historical listing, saved whole-object difference/stack report, proposed prefix scope, and previous decoder **as source data**. No input source or object was imported, loaded, executed, or simulated.

The original process completed with exit 0 in terminal `86dba1`; complete stderr is empty. Its stdout binds the complete 2,384,272-byte report `9539d9afa5e2c395fa8d4f2f7863892bdcb3f520`, SHA256 `7fb89d677d02624a178820f607ad08762b55994446f87a06f338dbf194a09378`. The report was produced once and retained unchanged.

## Actual coverage

| Caller | Half-open .text prefix | Bytes | Instructions | Final CALL | Boundary-exit edges | UD2 sites |
|---|---|---:|---:|---:|---:|---:|
| f12 | [22013, 23664) | 1,651 | 274 | 23659 | 4 | 3 |
| f10 | [25073, 27052) | 1,979 | 309 | 27047 | 6 | 0 |
| f31 | [56698, 57743) | 1,045 | 177 | 57738 | 2 | 6 |
| Total | Three separate prefixes | 4,675 | 760 | Three CALLs | 12 | 9 |

All three prefixes are decoded from actual object bytes before saved listing operands are parsed. Each instruction retains raw bytes, length, opcode/prefixes, REX, ModRM/SIB/displacement, immediate width/signedness, register widths/aliases, explicit memory operands, access directions, conditional flag annotations, and control targets. Unknown encodings are rejected without fallback to the listing or another disassembler.

The old listing has 12,069 rows covering all 72,470 text bytes. Its raw bytes plus exactly three frozen rel32 replacements equal the current complete text. Reversing these replacements in the complete current object also reproduces the fixed old whole-object identity.

| CALL offset | Historical raw bytes and target | Current raw bytes and target |
|---:|---|---|
| 23659 | `e8b2f1ffff` → 20002 | `e875b60000` → 70373 |
| 27047 | `e876e4ffff` → 20002 | `e839a90000` → 70373 |
| 57738 | `e8aad1ffff` → 45881 | `e856310000` → 70373 |

Every original listing row is retained verbatim. The three CALL rows have explicit historical/current relations. All 760 decoded projections agree with independently parsed operands after only these declared transformations. Non-CALL operands are not rewritten.

## Partial control flow remains explicit

Target 70373 is f38, outside these prefixes. It is a callee outside the decoded interval. Each final CALL continuation is a boundary exit requiring normal callee return. Nine other edges jump to later code in the same caller; their alignment is checked against the complete byte-bound historical listing, but that later code is not decoded or proved here. The nine UD2 sites remain architectural terminals, without a claim of unreachability.

The report records 281, 315, and 185 edges for f12, f10, and f31, including outside-range and terminal edges. The source join binds whole functions, parameter counts, actual prologue allocations, and proposed block-address hints. Hints are checked for existing source names and instruction alignment only. They do not prove source operation or phi-value correspondence. The prologue load from RSP remains a real memory read.

## Source and original invocation

The new source is 53,756 bytes, Git `e50502bd71132f7e8d4d973bb912dc99105fb20c`, SHA256 `5234c07574ac06036851c3e3fb67afa4138effb84267022658c188841f338349`.

Nineteen complete definitions (20,559 bytes) are copied exactly from `69b9caa12ccec206af3151a5be086e4911b900a8`, including the restricted decoder and independent AT&T operand parser. There is no ISA extension. One ELF-text identity check is changed and verified forward/backward. Eleven new framing, joining, graph, control, and CLI definitions are identified in `source-derivation.json`.

ROOT reviewed the complete new source before authorizing its first invocation. The output's generic remaining-obligations list still requests source review; that original text is preserved, while the completed chronological review is recorded in `original-executions.json`. The frozen `recipe.json` likewise preserves its historical pre-execution status. Actual completion is recorded separately, not backdated into the recipe.

The invocation used CPython `-I -S -B`, fixed whole-input identities, a fresh output directory, exclusive 0600 output files, full output readback, and complete input/source postreads. The successful directory contained only `prefix-decoded-report.json`; no failure marker or extra file was accepted.

## Actual finite data controls

Truncating the final byte of each of the 760 actual instructions was rejected during the one new invocation. Eight additional controls were rejected: an instruction-interior target and an obsolete callee target for each prefix, one non-CALL listing operand mutation, and one unsupported opcode. These are finite framing/data controls, not execution of target instructions or a proof of the ISA implementation.

The earlier decoder program and its control suite were not rerun. Counts for this packet are: one new decoder invocation; zero compiler, disassembler, object/target, or guest invocations.

## Output custody and a retained transport diagnostic

After successful completion, an initial attempt to transport the entire saved report through one tool response returned exit 0 from the read-only reader, but the delivery inserted an omission marker after 524,288 characters. Parsing that incomplete delivered JSON was rejected. This was a retrieval failure; the original decoder and report had succeeded. The producer was not rerun.

A bounded reader then fetched twelve parts of the same saved report, at most 200,000 raw bytes each, checking stable whole-file identity on every read. The parts reconstructed all 2,384,272 bytes and both original hashes. The complete report was parsed with exact integer handling. The truncated delivery and all twelve complete bounded-reader terminals are retained in `actual/readonly-data-read-history.json`; the failed full delivery is not relabeled successful.

All published text leaves are immutable Git blobs with complete readback. This author did not modify any Git reference.

## Remaining limits

This result covers restricted decoding and saved-data correspondence. It does not establish CPU execution, CPU emulation, general compiler correctness, complete caller semantics, or whole-kernel qualification.

Entry-to-final-CALL HIA operation/phi/value correspondence remains a separate obligation, including every incoming edge to the final source block. Later proofs must preserve boundary exits and distinguish unreachable traps from merely decoded ones.

Memory annotations do not establish mappings, permissions, lifetimes, no-wrap conditions, or physical nonaliasing. Intrinsic CALL flag annotations do not imply callee flag preservation, completion, or correct results. Callee contracts, asynchronous events, CET/shadow-stack behavior, interrupts, traps, reentry, concurrency, and CAS/IRQ behavior after the CALL remain outside this packet. Historical kernel/native tests and the old 196-case runtime qualification were not run or inherited.
