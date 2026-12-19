# Complete f31 proof, flags and raw-data join

One new saved-data check completed as original terminal `68728f`, exit 0. Result `19b74d2d8e39274e205ce4ceb50251b524723a7c` is 187,047 bytes, SHA256 `21bb68e141bc5348d35db0bbade0988821c77bbb5d6b06f431f81e04447583ef`. Complete stdout is 894 bytes and stderr is empty. The fresh output directory contains only `join-report.json`; all ten complete inputs and the method were read again and remained identical.

This is agreement among fixed saved reports, original data-run records and raw object bytes. It is not another machine-equivalence proof or a runtime/kernel qualification. The conditional proof's ten premises and the flags analysis's six assumptions remain in the result.

## Complete scope

| Item | Check |
| --- | --- |
| Function | f31 in d4de, offsets [56698, 58697) |
| Raw function | 1,999 bytes from complete ee8035 object |
| Rich decoded records | Original 177 prefix plus 154 suffix rows; all 331 match current raw bytes |
| Complete CFG | 343 edges: 333 normal, one callee, seven UD2 terminals, two RET terminals |
| Saved proof paths | Seventeen block paths and one entry prologue |
| CF/ZF reads | All 66 path occurrences and all 21 distinct consumer sites |
| Read relations | Saved value equals latest saved path definition; writer equals independent forward/backward origin |
| CALL | Proof clears its two modeled flags; separate flags analysis makes all six arithmetic flags unknown on conditional return |
| Shifts | All seven sites; different conservative treatments agree at every observed consumer |
| OR | The fixed OR is included in raw and saved-writer checks |

Every direct rel8/rel32 target is recomputed from raw bytes. Normal targets must be instruction starts. The sole external CALL target is 70373, with conditional continuation 57743. The proof label `return` and flags label `return_to_caller` are joined explicitly only at the two RET endpoints; the callee edge is not traversed.

Every saved trace row is checked against raw offset, size, bytes and normalized operation. Adjacent rows must be normal CFG edges. The union of all traces covers all 331 instructions. All 66 full saved value/writer rows must equal the proof's top-level relation, including block/path coordinates. Values are compared as exact JSON data, without evaluating expressions or conditions. Each writer must equal the independent must-defined origin at the matching consumer.

## Fixed inputs

| Input | Git blob | Bytes |
| --- | --- | ---: |
| Complete-f31 proof | 65e5bfdeeba1a6ced8c4911daa83ca8c6545cc05 | 4,908,144 |
| Complete-f31 flags | 8adf9c0efeb26c48bf81fe9ed897e52623aa8753 | 640,771 |
| Prefix decode | 9539d9afa5e2c395fa8d4f2f7863892bdcb3f520 | 2,384,272 |
| Suffix decode | 56d4f79be95acf4f6a8b1be56f6cf7e5b6260ba8 | 514,666 |
| Whole object | ee8035b0ebab314f02a2bfa7f262f80721dd24bd | 73,120 |
| Whole source | d4de068775008199b30699cd89f756220d5b8f6a | 85,613 |
| Proof original record | 3a66c9c156aa6b3cfcd15fcbfbc97abaf7af7904 | 9,612 |
| Flags original record | 52127780a66251c829c3e1db872e6b244506c766 | 24,920 |
| Complete proof stdout | 71a54f921292e029c43be9b9b419277458c9ed78 | 355 |
| Complete proof stderr | e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 | 0 |

All 8,641,473 input bytes have length, SHA256 and Git identities. Existing complete inputs remain at their immutable locations; no duplicate large input archive is added.

The selected proof is observer `4663342ca6c8c91605b0bfb1aa286d6e3d8253b5` with checker `67586fcfbdeccd764d5949a23d3ca8f50bf7aeaf`: initial `d7810c`, session 30491, successful terminal `cdb803`. The preceding failed version remains `e0211c`, exit 1. Its separate failed payloads are not reverified here or relabelled as successful.

The flags source is `0f14a20190671cabe1882dabf16267955e05b2fc`, original terminal `1f6f02`. Both successful reports are joined to their complete streams and original records. Duration decimals are parsed exactly as metadata; semantic JSON numbers are exact integers, with duplicate keys and noninteger semantic values rejected.

## Preserved boundaries

The raw CALL instruction's intrinsic flags effect does not describe the called function. Both saved choose paths clear CF/ZF after their conditional callee contract. The independent result sets CF, PF, AF, ZF, SF and OF to UNKNOWN_CALLEE_RETURN and propagates those six origins into the first continuation instruction. A fresh writer must precede each later observed read.

The proof forgets CF/ZF at each shift. The independent result retains count-zero preservation and distinct one/many-count origins, including undefined outcomes. This join reruns neither analysis: every observed read follows a fresh exact writer consistent with the independent origin. Shift counts, path feasibility and expression truth are not recomputed.

All accessible-memory, stack isolation, immutable code mapping, uniform bias, normal-return, no asynchronous interference and other conditional premises remain. Prior helper/callsite reports are referenced through the fixed proof observer's complete input identities; their full bytes are not independently reopened here. This join does not strengthen the helper's result interval, extend the proof's two-flag model to the other four flags, or qualify a live caller.

## Method and original observation

The frozen standalone method `tools/join_ready_f31_proof_flags.py` is Git `edb5da114161e8acb5e9e805ba82339d307e1ab1`, 47,748 bytes, SHA256 `98ed6983db5f7cbc8866cfd8d5f40af6541f6fa8ec4603f0d0ac878666f10cf6`.

ROOT reviewed its complete source before the first invocation. AST-only check: `1b2b24`; data staging: `e4e808`; actual new join: `68728f`; subsequent read-only whole-output check: `de7dd5`; report text transport: `7025be`. The latter readers did not rerun any program under analysis.

Three finite rejection controls ran inside the new join: a changed writer, a CALL missing its ZF kill and a RET relabelled as a trap were each rejected. These are data controls, not target execution.

`recipe.json` holds the exact fixed argv and input identities. `original-executions.json` retains the complete initial/terminal records, stdout/stderr, subsequent output-readback terminal and full report-transport terminal. `preparation-record.json` retains the exact staging argument and AST-only preparation. Files were created freshly as mode 0600 and read back completely.

Success requires original exit 0, complete streams/report agreement and absence of `join-failure.json`. Marker absence alone is insufficient. Existing proof, flags, decoder, compiler, object, guest and native programs were not invoked. The author did not modify a Git ref.
