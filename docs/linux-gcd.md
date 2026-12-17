# Linux unsigned-long gcd component

## Delivered source

`src/linux_gcd.hepta.in` exports exactly `gcd(u64,u64)->u64` under the unchanged original link-views profile. Both arguments are complete unsigned64 words. The result is their greatest common divisor, with `gcd(0,0)=0`. Its source is frozen as Git9836c7fd0bf6ccd48cb4071b5365da450f847d87.

The Linux reference is [lib/math/gcd.c at7595a62d](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/lib/math/gcd.c), original blob62efca6787aef244b769b82a28b36aa304db2104. The complete GPL-2.0-only source and declaration are retained in this package. The implementation follows the original numeric even/odd fallback directly: OR/zero guard, isolated least set bit, b normalization, a normalization, early returns, unsigned swap, subtraction, first shift, conditional addition, second shift.

The original efficient-ffs branch and its static-key choice are retained as reference data. The mathematical proof establishes the same numeric gcd for that branch; the new function does not read a static key or implement CPU dispatch. The fixed C data model is x86-64 LP64. No ILP32 or live-kernel configuration is inferred.

## What is established at source level

The component contains one function,15 blocks,31 typed instructions and15 terminators. It has no HIA calls, imports, memory operations, borrowed views, allocation or recursion. Each of its four checked-shift sites uses the constant one. It returns through a single shared u64 result block.

The proof in `docs/linux-gcd-proof.md` establishes the common power-of-two invariant, preservation of the gcd, positivity of the next state, and a strictly decreasing natural-number sum. It separately proves that the original conditional addition cannot overflow, even when inputs have bit63 set:

```
((H-L)/2)+L = (H+L)/2 < H, when H>L.
```

The right-hand sum is a mathematical65-bit expression. The actual implementation first subtracts and halves before adding. This distinction is preserved in the independent SMT reference.

The QF_BV input proposes14 local counterexample checks and five fixed negative controls. It checks word arithmetic, normalization, ordering and progress, including a full64-position independent least-set-bit reference. The common-divisor argument and loop termination are written explicitly in the proof; this file is not a new HIA interpreter or an arbitrary bounded unrolling.

No expected solver answer is an actual solver result. All solver, compiler, model and native result fields remain null.

## ABI and predicted metadata

The public C prototype is:

```c
unsigned long gcd(unsigned long a, unsigned long b);
```

The ABI specification is `compatibility/linux-gcd-abi.json`. It consumes two scalar machine argument words and returns one u64. effects(trap) retains the original mask8 required by checked shifts, even though the constant shift counts cannot trap for legal input. The source uses no additional effect or profile.

The complete predicted metadata is retained in `expected-metadata.hex`: a32-byte HIALVW01 header plus one320-byte export record,352 bytes total. It has parameter type codes[1,1], result1, effect8, symbol index2 and contract1. This is a source prediction, not a compiled section. A future original object must still be read in full and independently compared.

The original compiler emits one SysV wrapper-to-body CALL. There are zero source calls and zero external call relocations. The existing graph's effect gate and all original toolchain locks remain unchanged.

## Further validation is separately gated

`execution-plan.json` describes future exact-input solver runs, two invocations of the original810457-byte ordinary58c compiler with its existing120-second bound, and a finite userspace differential check. The native check will compare the exported unsigned-long function to an independent remainder-based Euclidean oracle and the exact original C numeric branches.

Future records must preserve complete source/tool/input/output bytes, metadata, every original stdout/stderr, command and exit status. Solver unknown/error/timeout or missing named answers cannot count as success. Finite native samples cannot replace the all-input source proof or prove the original compiler.

The source package contains15 complete fixed references totaling349453 bytes, including the pinned Linux files, unchanged original compiler language/effect/metadata sources and two clearly identified sibling syntax examples. The historical original58c receipt remains evidence for that original toolchain, not a new compilation of gcd.

Preparation performed only source authoring, text/JSON/byte review, hashes and immutable Git blob round trips. It did not run a new parser, validator, HIA program, fixture campaign, solver, compiler, linker, native entry or CI. No branch ref was changed by this authoring agent.
