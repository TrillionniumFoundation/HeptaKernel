# Observed Linux software hweight validation

The four HIA software bit-count functions have completed original-compiler,
SMT and finite LP64 native validation. The current machine-readable result is
[linux-sw-hweight-observed-validation.json](../compatibility/linux-sw-hweight-observed-validation.json).

This page indexes the existing completed run
[50141089579](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/50141089579).
It introduces no new compiler, C build, native execution or solver result.

## Observed results

| Layer | Observed result |
| --- | --- |
| Original HIA compiler | Two successful calls with identical complete 4,720-byte objects |
| Object contents | 2,545 bytes of HIA text, 1,312 bytes of typed metadata, four exports, zero external relocations |
| Fixed bit-vector queries | 14 UNSAT equivalence/range queries and four SAT controls |
| LP64 native fixture | 593,376 u32 cases and 165,680 u64 cases |
| HIA calls | 1,945,808 |
| Original Linux reference calls | 7,783,232 across four arithmetic configurations |
| Independent transcript checksum | `9ddbe7f64e74b026` |

The input domain for `__sw_hweight8` and `__sw_hweight16` remains all u32
values; each counts only its selected low bits. The remaining exports count
all 32 or 64 input bits. The fixed source and
[all-input arithmetic argument](linux-sw-hweight-proof.md) describe the
widths, total checked shifts and the equivalence of Linux's multiplier and
shift/add configurations.

The [archived ROOT result review](../validation/linux-sw-hweight-integrated-ci-50141089579/root-result-review.json)
records complete original artifact verification, the unchanged original
58c compiler, exact object contents, actual solver responses and native
results. Its [saved-data observation](../validation/linux-sw-hweight-integrated-ci-50141089579/data-observation.json)
contains the source, object and original-result identities. The new index
joins these two records with the unchanged source files and an independent
integer-only recomputation of every fixture case and checksum.

## Source contracts and current outcomes

The existing
[source ABI specification](../compatibility/linux-sw-hweight-abi.json)
and integrated-validation input contracts remain the frozen inputs of the
historical run. Their source-stage status describes their original creation.
Consumers needing observed execution status should read the new result index
and its linked original evidence.

The qualified object is `7ff667c6dd3c6055aad27f1f672eb0c7ee9b3f02`, with
SHA256 `5ffa9898dcb710514f5c9a6c0214411a46650ae722bf914e13b852e299bc0fe5`.
Ordinary library-build adoption remains a separate integration task.

## Retained limits and history

The original failed run `50124978681`, in which the P64 query returned
`unknown`, remains preserved. The successful run used the separately
reviewed balanced bit-sum expression. No historical failure or source
contract is rewritten by this index.

The native evidence qualifies the stated LP64 function calls. Native ILP32
ABI, universal compiler correctness, composed-graph policy and live kernel
replacement retain their separate open requirements. The complete Linux
rewrite gates receive no closure credit from this index.
