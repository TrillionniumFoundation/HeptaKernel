# Direct native qualification of the Linux GCD export

Status: standalone double compilation and the finite native arithmetic/ABI run passed. The original compile scene's planned 37-member archive was not completed; that historical gap remains. The new recovered-input native run has complete preserved delta evidence.

The unchanged [HIA source](../src/linux_gcd.hepta.in) exports `gcd(u64,u64)->u64` under the existing link-views profile. The source contract and all-input argument remain in [the GCD proof](linux-gcd-proof.md) and [ABI specification](../compatibility/linux-gcd-abi.json). The LCM component already used the same numeric body privately, but its results do not qualify this standalone exported symbol.

## Finite comparison

[The C fixture](../tests/linux_gcd_native.c) calls the standalone export on each pair and its reversed pair. Every result must equal the complete pinned Linux fallback and an independent remainder-based Euclidean oracle. The small domain additionally enumerates every possible positive common divisor. Both-zero input has the explicit result zero.

| Cohort | Input pairs |
| --- | ---: |
| All pairs in 0 through 255 | 65,536 |
| Cartesian product of 190 full-width boundaries | 36,100 |
| Bounded odd pairs shifted by every legal count | 15,445 |
| Adjacent words near UINT64_MAX | 1,024 |
| Fixed xorshift word pairs | 4,096 |
| Consecutive Fibonacci pairs through the last representable pair | 93 |
| Total | 122,294 |

The observed run completed 244,588 native calls, returns, Linux comparisons and Euclidean-result comparisons across all 122,294 pairs and six cohorts. Small-domain enumeration completed 11,152,000 divisor trials. The Fibonacci cohort reached 92 Euclidean divisions. The complete 318-byte stdout matched the frozen expected bytes, including the ordered-result fingerprint `fb3719dfd470d474`.

The arithmetic preparation was actually evaluated as plain JavaScript integer data. It independently reproduced all cohort counters, every small-domain divisor enumeration, the fixed random endpoint and the complete ordered result fingerprint `fb3719dfd470d474`. It neither parses nor executes HIA, C, or machine code.

## Fixed reference and reuse

The complete 190-value array and the diagnostic, remainder-oracle, fingerprint and random-generator routines are retained from the qualified LCM fixture. The GCD reference header retains the exact whole GCD body from the LCM reference. It selects the pinned Linux numeric fallback using the same fixed macro environment; it does not execute static-key or CPU dispatch.

The Fibonacci generator checks subtraction before each addition, so every generated sum fits unsigned long. Common-shift operands are checked against UINT64_MAX shifted right before any left shift. All input loops and counter totals fit LP64. The fixture is ordinary C11 and uses no unsigned-128 extension.

## Observed qualification and evidence

The unchanged original 58c compiler produced two complete identical 3,888-byte objects, with exit zero and empty stderr. The sole export is `gcd([1,1])->1`, effect 8 and contract 1. The canonical object has 2,803 bytes of HIA text, 352 bytes of complete metadata, no imports and no external relocations. Its 59-byte export wrapper begins at text offset 2,744.

After the execution VM was replaced, those same object bytes and the frozen source/fixture/reference were restored from Git into a new data directory. No GCD compilation was repeated. ROOT then ran the reviewed method once: one GCC build and one native invocation, both exit zero. Both command cleanups and final cleanup reported closed ownership with no signals or reaped descendants.

The frozen saved-byte checker compared every HIA text byte and every metadata byte in the 20,776-byte native ELF against the original object. The nonexecutable-stack header and zero external-relocation premise also passed. The post-run data pass rechecked all 103 preflight input paths, all 47 task/plan baseline files, the 49 shared qualification files and six host executables plus two helpers. The new 12-member delta archive preserves all new task outputs and the data-sealing method with original modes and complete gzip/TAR/Base64 round trips.

The [original native report](../validation/linux-gcd-native-8180/report.json), [initial terminal](../validation/linux-gcd-native-8180/original-initial-terminal.json), [final terminal](../validation/linux-gcd-native-8180/original-final-terminal.json), [whole linked-byte review](../validation/linux-gcd-native-8180/linked-byte-review.json) and [custody record](../validation/linux-gcd-native-8180/custody.json) bind the actual result. The [complete delta transport](../validation/linux-gcd-native-8180/new-originals.tar.gz.b64) retains all new raw evidence.

The original compile scene's 37-member archive remains `NOT_COMPLETED`. The preserved compile report, terminal, complete object/Base64 and canonical report establish the recorded double-compile result; the new recovered copies do not recreate the original physical scene. The original source, fixture and reference remain byte-identical.

This observed native fixture selects the pinned Linux numeric fallback only. It does not execute efficient-ffs/static-key dispatch, an ILP32 ABI, kernel/IRQ stack validation, or a guest. The existing all-input source proof remains a mathematical argument; no SMT run or compiler-correctness proof is implied by these finite observations. Host executable identities were checked, but host libraries and SDK closure are not claimed hermetic.
