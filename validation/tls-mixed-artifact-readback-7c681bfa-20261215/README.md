# Fixed original mixed TLS gate artifact readback

[Run 49429481878](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49429481878), [job 152150569550](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49429481878/job/152150569550), at diagnostic source `7c681bfa1c0b79abe4fe6101095da7cbe89c4f8d`, completed successfully on 2026-12-15 from 00:29:19 to 00:29:49 UTC. This is a read-only diagnostic PASS. The original e774 compile refusal and 646 stack failure remain FAIL.

The original job log is 2599727 bytes, SHA256 `2d361a84f3e6717b08a7367ba47152151928855a14dc6f500b526f64fc5ee17a`. Both complete printed receipts, original HIA/authoring text, author reports, compile command records, original failure reports, function inventories and the full static stack report are retained separately as well as in that log. Extracted original text is byte/hash-matched to the selected ZIP members; both printed function inventories and the stack JSON match the files recorded in the diagnostic's output inventory.

## Original artifacts actually read inside CI

| Original source | Original run / job | Artifact | ZIP bytes | Original files / expanded bytes |
| --- | --- | --- | ---: | ---: |
| e77430300014d0b97c82c5414e040a3a8e3ed90b | 49425910567 / 152138088917 | 16827111435 | 2160692 | 73 / 11812199 |
| 646d8bbfae7a0e175b73e4ef15ea305b5559a248 | 49427734743 / 152144447924 | 16827163280 | 2321590 | 80 / 12926450 |

The diagnostic verified both fixed ZIP SHA256 values and read every member for CRC, length and SHA256. The two complete ZIPs, original ELF, raw decoder outputs and all member inventories remain in [artifact 16827888028](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49429481878/artifacts/16827888028), 6007579 bytes, SHA256 `4db5b089dc1125c604b6d077843008eda179049edd5dc8fad024d0d19db00a46`. This evidence collector retrieved the log and API metadata; it has not separately downloaded that outer diagnostic ZIP.

## Observed 646 stack failure

The exact original object has SHA256 `162ffc1ec91be9fe869fd948abfe218b7bde7eb881ad8d8264047127e51b18e5`; its complete text has SHA256 `4df8d38861df81a656ce951820cb0beb360d999e9a04aaa9b80f4135b57525a4`. It equals both original compile stdout payloads.

The unchanged canonical Analyzer reports **C=40552 bytes**. The original formula gives **3*(8+40552)+4096=125776**, exceeding the unchanged **65536** budget. It bound 50 native functions, including the external ABI wrapper, and 719 direct call sites. The deepest static chain is:

| Text offset | Derived HIA function | Derived source name | Transitive bound C | Debt at critical CALL |
| ---: | --- | --- | ---: | ---: |
| 0 | wrapper | original compiler ABI wrapper | 40552 | 72 |
| 78 | f0 | compile | 40472 | 3896 |
| 10830 | f1 | admit_objects | 36568 | 3208 |
| 30964 | f8 | object_header | 33352 | 7896 |
| 69637 | f11 | object_records | 25448 | 3256 |
| 76414 | f12 | record | 22184 | 10600 |
| 240119 | f30 | allowed_record | 11576 | 6296 |
| 302099 | f38 | allowed_record_7 | 5272 | 3144 |
| 19034 | f3 | uint | 2120 | 1336 |
| 18670 | f2 | within | 776 | leaf peak 776 |

Each critical CALL adds its original eight-byte return address. The leaf has a 776-byte static maximum. These are complete original static proof results, not measured execution or new code. The only named ELF export here is the outer `f0`; private ELF symbol lists are empty.

The source names in the table are separately **derived** from the exact original HIA and the pinned compiler's call-order rules. The fixed emitter scans functions, blocks and operations in textual order; its wrapper calls HIA function zero and each ordinary nonself call targets its declared function ordinal. Matching every HIA call in order against actual native call addresses produces a bijection over all 49 HIA functions, all 49 nonwrapper native nodes and all 718 nonwrapper calls, with zero count/target conflicts or self-calls. The complete 718-edge mapping, source line locations, source identities and rule provenance are retained in `derived-hia-call-order-binding.json`. This derivation does not invent ELF private names.

All original canonical checker, ELF reader, policy and declared test-source bytes were matched to their original ZIP copies before use. The unchanged Analyzer limit and three-times-plus 4096 policy were retained. One canonical objdump decode and one retained identical decoder read matched the full byte/instruction stream. No object was loaded as executable code.

## Original e774 capacity findings

The original e774 HIA is exactly 278939 bytes, SHA256 `e74da77efb67a7ce20a476cc5c35ff4b9c161837a1bda91b2460f3803c5d011d`. Its `allowed_record` function has **501 blocks and 3495 addressable SSA slots**, exceeding the original 256/2048 limits. The compiler's internal first rejection was not printed and remains UNKNOWN. This measured text inventory replaces the earlier source-only estimate without changing the old failure.

The original 646 source is 262333 bytes, SHA256 `2edfd9876bbe6036d54757bbebb13c80418f68d4c92a7116984ec1fda40494f3`: 49 functions, 1231 blocks, 4291 instructions, with all per-function block/value limits satisfied. That progress did not satisfy the fixed stack budget.

## Custody and limits

All seven current diagnostic source inputs match their exact Git blobs, byte lengths and SHA256 values. The manifest binds every payload retained here. The source and output inventories were reread in CI; original archived code was never imported or executed. Evidence collection performed only read-only GitHub retrieval and in-memory text/JSON/graph comparison.

There were **zero new compiler invocations, native subject entries, privileged executions or guest boots**. The ordinary gate remains unqualified; no runtime matrix was rerun by this diagnostic. Mixed-graph admission, runtime qualification, default syscall 158 and full Linux acceptance remain false/HOLD.
