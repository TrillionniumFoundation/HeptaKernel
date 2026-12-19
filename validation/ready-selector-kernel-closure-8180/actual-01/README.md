# Eleven ready-selector modules: original compiler pairs

The eleven fixed HIA sources in candidate manifest `7110c634c7d34ce389e731fdea0461cea589a0fa` each completed two original HIA kernel-compiler invocations. All 22 child processes exited zero, every compiler stderr was empty, and the two complete outputs for each module were byte-identical. This evidence commit records the builds and their original bytes. Source/test adoption and the stack review are tracked separately.

## Fixed build inputs

- Compiler: 844,026 bytes; SHA-256 `970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4`; Git blob identity `a7b833c667f7c2ccfc7a7a5f603df5d2144bdf62`. Its separately recorded reconstruction is under [new-kernel-compiler-pairs-8180](../../new-kernel-compiler-pairs-8180/).
- Observer: [observe-kernel-module-pair.py](../observe-kernel-module-pair.py), Git blob `1d7643b0031e3201acf72a01cdaa7f955f489da5`. It accepts the kernel-object profile only, checks the complete source header and exact exports, and uses fresh output directories.
- Eleven source modules total 557,492 bytes. Their original ABI headers and exported function names are retained.
- The source change propagates the ready-selector/fls64 pair through three leaf modules and eight downstream module copies. The complete source relation preserves 167 existing functions and changes one call target in each of 27 existing functions; 20 changed sites are statically reachable from module exports and 7 are retained unreachable copies. Each module adds two private helper definitions.

Every invocation had explicit per-child wall, CPU, address-space and output-file bounds. [original-executions.json](original-executions.json) preserves the direct launch arguments, initial/final tool terminals and frozen specifications. [actual-output-identities.json](actual-output-identities.json) binds each source, object, text section, export and original terminal.

## Original outputs

| Module | Source bytes | Object bytes | Object SHA-256 |
| --- | ---: | ---: | --- |
| ready_exchange | 7851 | 7352 | `5912efa69632f5d22dcb3e55c52ecc07f6c2b3e0e81307bee73e2b9ca1713984` |
| running_block | 7801 | 7208 | `059bc73e362be483f3be06f98103a898073501c16509d8f880c9db00a16608d1` |
| idle_select | 8624 | 7920 | `6a59fa51ab4c43ddb8c2bf256451b0e97dd4662cdedfb998aadc2983bea15138` |
| dispatch_policy | 19797 | 18232 | `3bcc3ef12cf7480ebb7954da9ae4da3e1b3b71570bdc385ebebaa6c5c8b97f54` |
| reserved_policy | 20506 | 19048 | `9ee951a82ee60902817e15d6682a8b6a3526964a92ff4c79b5e6c887dca0101a` |
| dispatch_compose | 76578 | 66248 | `bf7e171e59b578d4eb58afeaa0086613cf0f62b85fa99d48e7d9f8ce28934e8e` |
| dispatch_failstop | 80612 | 69192 | `409aec9e67a2c0d9d93bc84256b4e97d726b3d2252971129d343c5d54bce28d3` |
| terminal_dispatch | 79715 | 68512 | `eb3d154a3cfbf902bf5a9653817cdd098e59bc9d993813fe1b4be9e288a4ed5e` |
| frame_content | 86275 | 73656 | `baecd5d7e2d16a80cfc895f3ff977d8c3b537d9ca2f77cf787507074a8536bc6` |
| restore_select | 84120 | 72256 | `38d3abb1b1b6fbe1486cea0637dae78c5e9609b4a78c73306d56c8f1e61e9770` |
| stack_bounded_dispatch | 85613 | 73120 | `e940a498c0ec37bfcd4875f2ab25d9e08d6bdac2770fa255b83653571c69a4a4` |

One complete output set is **482,744 bytes**, including **475,550 bytes of text**. The original pairs use the required export set: `f0,f1` for ready_exchange and `f0` for the other ten modules. All eleven objects have zero undefined symbols and zero relocation records.

## Independent data review and custody

[The independent pair review](../../ready-selector-eleven-module-pairs-peer-8180/) read 149 complete fixed files, totaling 12,624,938 bytes, and checked unchanged post-read identities. Its new read-only terminal was `08bcac`, exit zero. It checked all original outer terminals and 22 child compiler records, the whole output pairs, all seven ELF sections, the symbol tables and export ranges, the empty GNU-stack marker, and reconstruction of every non-text object byte. It did not execute the produced objects.

[The custody packet](custody/) holds all 140 original files (11,323,932 bytes), including every compiler/source/observer copy, both outputs and stderr streams, reports, specifications, complete outer streams and the eight root records. The gzip archive is 2,255,781 bytes with SHA-256 `be44f66d8bd4d984cd9e305655cbd137bf60bda9ecb2e4d762ccba400aa7930e`. Its six Base64 parts have complete remote readback; the reassembled whole gzip identity and all archived member bytes were checked. The new preserver finished at terminal `4c5920`, exit zero, without replaying a producer. ROOT independently read all remote parts and decoded the full archive identity.

## Qualification

This packet establishes deterministic compiler output for these exact eleven sources and the recorded ELF structure. It contains no new kernel-object execution, native unit, guest boot, legacy 196-case run, source-to-machine semantic proof, or whole-system Linux gate closure. The stack budget for the changed stack_bounded_dispatch object requires its own exact-object analysis.

The **22 new HIA calls** are recorded separately from the prior **48 component/catalog calls** and the prior **4 calls** in the reconstructed-compiler and complete ready_claim chain. This campaign adds no component scope and resumes no stopped execution path.
