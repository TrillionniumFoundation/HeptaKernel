# Linux Hex: HIA SOURCE qualification

The three HIA entry points in `src/linux_hex_v1.hepta` have passed the actual, frozen ordinary SOURCE execution and the independent root review described here. This increment adds 58 canonical source, contract, reference and test files and retains one existing shared compiler lock. The complete input set is 59 files and 742,311 bytes; 23 pinned Linux reference files are included in that set.

## Entry points and caller contract

| Entry point | Implemented behavior |
| --- | --- |
| `native_linux_hex_to_bin_v1` | Converts the low eight bits of a u64 input to 0–15, or returns the u64 encoding of −1. |
| `native_linux_hex2bin_v1` | Decodes into the admitted destination span and returns 0 or −22. An invalid high nibble stops before reading the low nibble; an invalid low nibble produces no store for that byte. Earlier stores remain observable. |
| `native_linux_bin2hex_v1` | Reads each input byte, writes two lowercase hexadecimal bytes, and returns the destination end offset. Reads observe earlier stores when admitted spans overlap. A zero count preserves the original destination token. |

The bounded caller profile permits an arena of at most 8,192 bytes, a prefix of at most 4,096 bytes and a count of at most 2,048. Offsets and counts retain their full u64 values. The arena cap is checked before the zero-count path; positive operations check both complete spans before access. A caller-domain refusal returns −256 before memory access. The scalar contract defines low-byte normalization and does not establish a complete C `int` ABI correspondence.

The HIA source contains 3 functions, 25 blocks and 150 static instructions. Its source execution limits remain 65,536 instructions and 8,192 blocks per call, 16 instructions per block and one active frame. The static worst-case costs are 20 instructions / 2 blocks for scalar conversion, 59,431 / 6,151 for decoding and 36,901 / 4,103 for encoding. The reference inputs, arithmetic boundary cases and mutation checks are pinned by the complete core manifest.

## Actual execution

One PREP process and one SOURCE process were issued. Both completed with exit status 0. The SOURCE run reported 20 tests, zero errors, zero failures and no fatal error. Four project Python modules were loaded, and all 59 frozen source inputs retained their exact bytes and modes.

| Observation | Actual total |
| --- | ---: |
| HIA source calls | 5,622 |
| Returned observations | 5,616 |
| Admitted returned observations | 5,447 |
| Refused returned observations | 169 |
| Deliberate controlled nonreturns | 6 |
| Executed instructions | 1,597,303 |
| Executed blocks | 180,492 |
| Loads | 92,479 |
| Stores | 79,240 |
| Internal calls | 0 |

The returned observations comprise 5,600 canonical-source observations and 16 semantic-mutant observations. The six controlled nonreturns cover instruction fuel, block fuel and the checked u8 shift case. They account for 393 instructions, 57 blocks, 13 loads and 12 stores. Their partial memory effects are retained in the results; the run does not infer a zero-store rollback on an exception.

## Independent verification and original records

The root reproduced the complete static core, outer, reader-interface and synthetic-reader result objects before execution. The actual PREP review then passed 274 capture checks, 140 functional checks, 24 process checks and 17 additional authority checks. Its 18 complete original files total 284,322 bytes.

The actual SOURCE review passed 240 capture checks, 132 functional checks, 24 process checks, 16 additional authority checks and 69 raw-metadata checks. Its 17 new complete original files total 158,728 bytes. Four real fixed-version binary pages cover the nonempty critical outputs; twelve durable process files come from one complete actual UTF8 batch. The empty inner stdout has two metadata records and zero binary pages. Actual outer stdout is 323 bytes and outer stderr is empty; the 2,877-byte inner stderr is the successful test runner's own output.

The process evidence preserves the real `runner.py` mode 0700 and the other durable modes 0600. The SOURCE request omitted stdin and CPU settings; the durable CPU null is retained as a distinct recorded value. Directory and stream records bind to the original job, launch nonce and request digest.

The complete original Git response replay contains 31 PREP records and 28 SOURCE records. PREP's 28 collector create/read request serializations were reconstructed from the retained exact helper and inputs and matched their recorded identities; three PREP root GET requests and all 28 SOURCE requests were retained as actual request strings. This distinction remains explicit. A separate optional PREP summary CREATE returned an unknown result, followed by a 404 on its exact GET; that summary is excluded from success evidence and was not retried.

## Raw observations and current scope

The six raw streams have now been captured and losslessly archived: 23,645,304 uncompressed bytes and 5,744 LF rows, represented by 1,558,772 gzip bytes. Independent root replay passed all 513 byte checks, including complete compressed and uncompressed SHA256/Git identities, gzip CRC/ISIZE and LF counts. The archive contains nine actual binary objects; the corpus gzip is stored as four ordered parts. One data-only archive process returned exit 0; the SOURCE producer was not rerun. See the [archive replay guide](../validation/linux-hex-source-raw-archives-v1/hex59-r1/REPLAY.md), [root result](../validation/linux-hex-source-raw-archives-v1/hex59-r1/root-result.json) and [complete object map](../validation/linux-hex-source-raw-archives-v1/hex59-r1/root-row-map.json).

This qualification covers the bounded SOURCE semantics and the captured process provenance. Native compilation, native execution, constant-time behavior, the default kernel integration and full Linux acceptance remain open. The global completion gates are unchanged.

## Review entry points

- [Root SOURCE qualification](../validation/native-linux-hex-v1-20261223/source-r1/objects/79985be6b95fd341c402b680d301105fb2175c4b.json).
- [Root PREP qualification](../validation/native-linux-hex-v1-20261223/source-r1/objects/de37d81fdbb0c37891a14d2773da618e16657d50.json).
- [Complete SOURCE original index](../validation/native-linux-hex-v1-20261223/source-r1/objects/fac35f846ca33771acdca798c58ae04a78e9d248.json).
- [Complete core manifest](../validation/native-linux-hex-v1-20261223/source-r1/objects/ce65da06e282b8dd31f38573805bb46be35a99ee.json).
- [Original Git receipt replay](../validation/native-linux-hex-v1-20261223/source-r1/objects/8144315d0a1c31581544a7aa23d737bb84f0522e.json).
- [Public object and original-identity map](../validation/native-linux-hex-v1-20261223/source-r1/root-row-map.json).
- [Replay guide](../validation/native-linux-hex-v1-20261223/source-r1/REPLAY.md).
