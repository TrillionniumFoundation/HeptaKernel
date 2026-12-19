# Independent original BDD CI data review

This peer independently read the full run API, explicit attempt-1 jobs API, complete log, artifact inventory, and six complete source files at original head `7239c198d8ac3525be943a883802204e46537c96`. Run `50452254202`, attempt 1, job `155672826758` and all seven original steps completed successfully.

The new data-only method `3e42ea1147abc7417aba2048aa6b4b3e4abc1214` ran once successfully. It did not execute the BDD checker, HIA, compiler, old project code, native objects or guests, and did not rerun CI.

## Complete original data

The log is 987,330 bytes, Git `b974157c0113776379640600d858dd4fc4baef02`, SHA-256 `41764b16e83cefe9d1ca3a448c0074853baa4115ac093deec6022104d3bbf66f`.

The strict receiver validates 319 actual protocol frames: nine FILE records, 309 ordered PART records and one COMPLETE record. Shell-echoed exporter source is not accepted as protocol. All names, extents, base64 padding bits, SHA-256 values and Git identities match. The nine complete payloads total 701,819 bytes and bind the original run, attempt and commit. Six exported source/configuration files equal the complete files read from that original commit.

All nine decoded payload identities match the published parent `originals/` inventory. The published complete log, result and stdout were also fetched and compared byte-for-byte. This peer does not duplicate those large original payloads.

## Complete result and controls

The 639,400-byte result is `a51d2a31ddbbe18b8474408cce7af961e4fd9cfb`, SHA-256 `6e7e344f7b968b5f42e0b06f29100d1aa4252f00758364c8c5c377ced307c728`.

The review checks every one of the 64 namespaces and 2,080 ordered count/cursor rows, all reported trap/result flags, result-node ranges, and aggregates. Maximum reported nodes are 255,729; total allocated nodes are 7,108,881. All 65 stdout records bind the full result. Progress counts are cumulative: `count * (count + 1) / 2`. Complete stderr is empty.

The original checker reports 256 Boolean/arithmetic controls and four mutation controls. The peer verifies all four full mutated-function identities and independently calculates cyclic-priority expectations for their recorded witnesses:

| Mutation | Exact ready mask | Expected | Reported actual | Trap |
| --- | ---: | ---: | ---: | --- |
| Wrong idle sentinel | 0 | 64 | 63 | false |
| Ignores cursor suffix | 3 | 1 | 0 | false |
| Last cursor invalid shift | 9223372036854775808 | 63 | 0 | true |
| FLS increment twice | 1 | 0 | 1 | false |

The JSON reader rejects duplicate keys and preserves large integer tokens exactly. It does not execute the mutated source functions or independently rebuild the BDD node graphs.

## Complete local comparison

The local original `da552533be966fcaf72f5fdd950943bd8cad1e95` is 639,375 bytes. Full recursive comparison covers 29,788 fields. Exactly four differ: the three input paths and wall time. Every other field, including the exact bit-63 integer witness, is equal. These are two hosts running the same checker, not separate proof engines.

## Inventory and qualifications

Artifact `17295839280` is recorded from the full API inventory: 53,354 bytes, advertised SHA-256 `216a10b497f6e7c2e199cd1c32a3072223c494ebad5638fdc4aa7d7ac42f36db`. No ZIP was downloaded; no archive-byte or CRC verification is claimed.

The original result qualifies only its explicit unsigned source fragment. External formal-proof-kernel acceptance, compiler correctness, machine-code semantics, atomic scheduler/concurrency behavior and new native/guest qualification remain false. Full Linux remains unqualified.

The execution record retains two data-setup diagnostics: a stray assignment before utility checks, and a JSON-store attempt on an exact BigInt. Setup was corrected without changing original evidence or running the model. The final pinned complete validator then ran once successfully.
