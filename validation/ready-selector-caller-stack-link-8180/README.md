# Three selector CALL sites and the complete saved stack bound

This packet records a new read-only audit of the upstream call graph and the existing conditional stack calculation for the fixed `stack_bounded_dispatch` object. The new data method completed once, original terminal `219c2a`, exit 0, with empty stderr. It did not run a prior analyzer, decoder, compiler, window checker, target or guest.

## Findings

No missing CALL-return or saved-RBP qword was found. All **33 machine frames** use:

```text
B(f) = local allocation(f) + 8-byte incoming return + 8-byte saved RBP
       + max B(child)
```

The exported wrapper itself is included: 160 bytes of allocation plus 16 bytes of control storage. RET consumes the already-counted return-address qword; it does not allocate another return qword. Compiler-created argument vectors and result cells are already inside their caller's allocation, so they are not added twice.

The complete conditional bound remains **15,136 B**, against the unchanged declared fixed-frame budget **15,352 B**, leaving **216 B**. The budget is 16,376 usable bytes minus a 512-byte canary reserve and a 512-byte external-overhead reserve. Those reserves remain declared values, not new runtime measurements.

The maximum is on this weighted call-graph path:

```text
export_wrapper_f0 → f0 → f32 → f17 → f9 → f6 → f4 → f2
```

There are three maximum callsite witnesses: the last edge may be the f4→f2 CALL at 6118, or either f4→f3 CALL at 6517 or 6832. All three weigh 15,136 B.

| Active frame | Allocation | Incoming return + saved RBP | Contribution |
| --- | ---: | ---: | ---: |
| export_wrapper_f0 | 160 | 16 | 176 |
| f0 | 2,512 | 16 | 2,528 |
| f32 | 2,976 | 16 | 2,992 |
| f17 | 1,584 | 16 | 1,600 |
| f9 | 1,616 | 16 | 1,632 |
| f6 | 2,128 | 16 | 2,144 |
| f4 | 2,304 | 16 | 2,320 |
| f2 or f3 | 1,728 | 16 | 1,744 |
| **Total** | **15,008** | **128** | **15,136** |

The reference is the external RSP immediately before its CALL enters the exported wrapper. Every complete frame and both control qwords are shown relative to that reference in the result.

## The three requested selector calls

Each requested CALL reaches the existing f38, whose nested f39 path costs **2,208 B**: (1,376+16)+(800+16). The three longest upstream paths through the exact requested callsites are:

| Caller and site | Longest export path through that exact site | Bound |
| --- | --- | ---: |
| f12 at 23659 | wrapper→f0→f32→f17→f10→f12→f38→f39 | 13,568 B |
| f10 at 27047 | wrapper→f0→f32→f17→f10→f38→f39 | 11,328 B |
| f31 at 57738 | wrapper→f0→f32→f31→f38→f39 | 9,504 B |

The complete result also records the two shorter upstream alternatives: f12 through the direct f32→f10 edge totals 11,968 B; f10 through that direct edge totals 9,728 B.

The f10 distinction matters. Its direct selector site has a local peak of **4,032 B** from immediately before entry to f10. Its complete recursive bound is **6,272 B**, because another branch calls f12. The data does not use the larger f10→f12 bound as if it belonged to the direct selector CALL.

## Parameter cells and complete child activation

All coordinates below are relative to the named caller's RBP. The three input qwords have a 16-byte stride: 24 actual bytes of input occupy a 40-byte convex hull.

| Caller | Frame allocation F | Input qwords start | Result cell | Complete f38/f39 activation |
| --- | ---: | --- | --- | --- |
| f12 | 2,224 | −2224, −2208, −2192 | [−1712,−1704) | [−4432,−2224) |
| f10 | 1,808 | −1808, −1792, −1776 | [−1296,−1288) | [−4016,−1808) |
| f31 | 1,584 | −1584, −1568, −1552 | [−1072,−1064) | [−3792,−1584) |

Before CALL, RSP=P−F. The helper's RBP becomes P−F−16. Translating its complete activation [-2192,16) gives exactly [−F−2208,−F) in caller coordinates. The argument cells begin at the adjacent upper boundary and stay inside the caller allocation; the result cell and caller controls [0,16) are also separate.

The caller argument names are joined in their exact source order:

- f12/choose: `cmask, cnum, ccur`.
- f10/preempt: `bits, realn, pc`.
- f31/choose: `cb, cn, cd`.

The independent saved geometry record `fd5cb496e9510640a9b1ac2d666e7b0f51cd8230` provides the local source/slot and window evidence. Its window method is not rerun here. This audit connects those fixed cells to the complete six-part child activation, the updated helper contract, all 42 saved compiler-created call vectors, and the whole weighted stack graph.

A source variable label is not a proof that earlier caller calculations produced its required value. The caller-value invariant and actual arrival at the CALL remain explicit preconditions.

## Complete fixed evidence read

Six whole inputs total **1,029,859 B**:

- Current complete HIA source: `d4de068775008199b30699cd89f756220d5b8f6a`.
- Current complete object: `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`.
- Full saved old listing: `7ff647b8a6260fb63f47725ada246aca29d72e99`.
- Saved complete stack-differential result: `c560f0bc36d1ed51f97310b8948f8129234fa485`.
- Independent geometry/source record: `fd5cb496e9510640a9b1ac2d666e7b0f51cd8230`.
- Current machine/flags/complete-activation join: `444dd3a27dd943dcad523e91123d0a6f5fe3f2e5`.

Each is read completely and checked by byte count, SHA-256 and Git blob identity, followed by a complete unchanged postread.

The new method reads all 12,069 saved listing records as data. Their raw bytes plus the three previously declared rel32 replacements reproduce all 72,470 current text bytes. Reversing those replacements reconstructs the complete old object identity. This binds the inherited normal-RSP analysis to unchanged frame instructions while updating the three call targets.

It also checks all 32 complete source-function identities, the ordered 41 source CALLs, all 42 machine CALL records including the export wrapper, every fixed prologue allocation, and all 104 saved LEAVE/RET pairs. It recomputes the acyclic weighted recurrence for all 33 frames and records all three maximum callsite witnesses and all five upstream paths through the requested sites.

The new checker does not perform instruction execution or reproduce the prior full RSP abstract analysis. It uses the original checked frame data, now tied to whole unchanged instruction bytes, as that part of the evidence chain.

## Limits retained

These are exact maxima of the fixed weighted call graph. They are safe syntactic upper-bound witnesses under the saved model, not demonstrations that all branch conditions on each path can hold together or that a runtime peak has occurred.

One synchronous, nonnested normal invocation is assumed. Code and saved control cells must remain unmodified; memory must permit normal accesses; external state pointers and their writes must not alias live frames or control cells, including physical aliases through other mappings. Interrupt, exception, signal, trap-handler, callback and abnormal-unwinding frames are excluded.

The complete source still uses the kernel-tlb profile and privileged operations in public f0. Neither this data check nor the arithmetic helper result qualifies the whole caller in user mode. The historical 196 runtime cases are not reused, and general runtime stack authority remains HOLD.

## Retention

The packet includes the exact new method, input manifest, complete result, original stdout/stderr and terminal, the AST/input reader and the post-execution original-data reader. All complete primary outputs are preserved. Large input archives are referenced by immutable identity instead of copied again. Git refs remain under ROOT's sole control.
