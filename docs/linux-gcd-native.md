# Direct native qualification of the Linux GCD export

Status: finite fixture and independent arithmetic preparation complete; the standalone GCD object and native result remain pending.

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

The planned total is 244,588 native calls and the same number of returns, Linux comparisons and Euclidean-result comparisons. Small-domain enumeration performs 11,152,000 divisor trials. The Fibonacci cohort reaches 92 Euclidean divisions, covering a longer division sequence than the LCM fixture. These are planned counts, not native observations.

The arithmetic preparation was actually evaluated as plain JavaScript integer data. It independently reproduced all cohort counters, every small-domain divisor enumeration, the fixed random endpoint and the complete ordered result fingerprint `fb3719dfd470d474`. It neither parses nor executes HIA, C, or machine code.

## Fixed reference and reuse

The complete 190-value array and the diagnostic, remainder-oracle, fingerprint and random-generator routines are retained from the qualified LCM fixture. The GCD reference header retains the exact whole GCD body from the LCM reference. It selects the pinned Linux numeric fallback using the same fixed macro environment; it does not execute static-key or CPU dispatch.

The Fibonacci generator checks subtraction before each addition, so every generated sum fits unsigned long. Common-shift operands are checked against UINT64_MAX shifted right before any left shift. All input loops and counter totals fit LP64. The fixture is ordinary C11 and uses no unsigned-128 extension.

## Completion conditions

Use the already-qualified original compiler and preserve two complete identical outputs, stderr, command status and every admitted input. Confirm the standalone object’s one [1,1] -> 1 export, effect 8, contract 1, complete 352-byte metadata, original canonical layout and absence of external relocations. The separate native step must compare the exact linked HIA text and metadata, retain bounded process ownership and original output, and match the entire frozen stdout.

The prior source package’s unexecuted SMT and older compile proposals remain historical source evidence. This fixture does not claim they ran, does not reinterpret LCM tests as standalone GCD tests, and does not change whole-kernel acceptance.
