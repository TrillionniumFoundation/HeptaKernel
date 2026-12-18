# Integer hash finite fixture source checkpoint

The GNU11 fixture is frozen source. It has not been compiled or executed. The HIA, retained Linux reference, constants, three-export ABI types/effects and 992-byte expected metadata are unchanged.

The fixed corpus plans 479,625 HIA returns, separated into 476,728 defined Linux comparisons and 2,897 invalid-width adapter comparisons. Each future return is checked against the retained reference and an independent 16-bit-limb product/window oracle. Every valid width is included. Widths 33..64 of generic LP64 hash64 retain the original u32 return narrowing.

The frozen author limb model executed only as pure V8 data arithmetic. All counts and four cumulative fingerprints equal ROOT's independently saved BigInt calculation. Final fingerprint is 5436f0118631dc59 and RNG state is 5e3e9dd33e9f3031. Of 72,606 valid hash64 cases above width 32, 70,232 discard nonzero high bits. These are mathematical expectations, not observed HIA or C results.

Five defined-arithmetic negative controls are separate from the HIA corpus: wrong multiplier, wrong shift interpretation, pre-shift narrowing, omitted final narrowing and a status alias. They make zero HIA calls. The source-data inspector checked all four literal arrays, all five expected mismatches and the entire 360-byte planned stdout. Runtime control results remain pending.

The raw HIA export retains its logical `u32 -> u32` ABI. For the fixed
x86-64 fixture, a separate GNU asm-label observer declares a `uint64_t`
machine return for the same symbol. It captures every RAX bit before the
comparison and fingerprint; the ordinary u32 declaration remains present.
This extra machine-register observation prevents C return narrowing from
hiding dirty high bits. Both checked exports already use uint64_t returns.
The original fixture declaration and the two exact changes are preserved
in the fixture history and correction relation; no candidate was executed
to make this correction.

The first mismatch reports the full input tuple, group/ordinal and HIA/reference/oracle results. The fingerprint uses the actual future HIA result. No invalid shift reaches the retained Linux bodies.

The earlier source and compile-plan checkpoints remain unchanged historical copies. Current ABI/docs now describe the prepared fixture without assigning compiler or native credit. No new HIA, GCC, native or guest invocation occurred. The VM is offline; ROOT owns any later current preflight and exact candidate dispatch.
