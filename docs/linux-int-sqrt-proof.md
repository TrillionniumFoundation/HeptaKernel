# Complete unsigned64 proof for Linux LP64 int_sqrt

## Statement and evidence boundary

The unchanged HIA is `83a2b8935219c06c846d42b9895727f15c524522`. The fixed reference is `gregkh/linux@7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `lib/math/int_sqrt.c`, blob `a8170bb9142f396263a4164db4d83ba56665bdef`.

For every integer N with 0 <= N < 2^64, the HIA export `int_sqrt(u64) -> u64` terminates and returns the unique integer R satisfying:

```
R^2 <= N < (R + 1)^2.
```

All squares and bounds in this proof are mathematical integers. In particular, at N = 2^64 - 1 the upper square (R + 1)^2 equals 2^64; it must not be reduced modulo 2^64.

This is a source-level mathematical proof and a separate collection of proposed SMT counterexample queries. No solver, HIA interpreter, original compiler, native C harness or kernel has executed this candidate during preparation. Expected SMT statuses are not observed results. The predicted metadata bytes likewise are not a compiler result.

## 1. Original C domain and the meaning of __fls

The original function and its public declaration both use `unsigned long` for the argument and result. The selected data model is x86-64 LP64: unsigned long has 64 bits. The bound x86 bitsperlong header explicitly chooses 64 when `__x86_64__` is defined and `__ILP32__` is not.

For nonzero N, the original `__fls(N)` is the **zero-based** index of the highest set bit:

```
h = floor(log2(N)), so 2^h <= N < 2^(h + 1).
```

The x86 definition uses BITS_PER_LONG - 1 - __builtin_clzl(word) for a constant word, or the bit-scan-reverse instruction otherwise. The generic definition returns the same zero-based index. Both document undefined behavior for zero. The original int_sqrt and the HIA return before initialization for N = 0 or 1, so their nontrivial initialization never asks for __fls(0).

This proof deliberately uses `__fls`, not the one-based `fls` or `fls64` convention.

The separate BITS_PER_LONG < 64 definition of `int_sqrt64` is excluded from this public ABI. On LP64, the header also contains a u32 inline wrapper named int_sqrt64; this package does not add that wrapper as a second export or qualify an ILP32 calling convention.

## 2. Highest-bit initialization without a helper call

Let N >= 2 and let h be its highest set-bit index. The initialization performs:

```
s1  = N   | (N   >> 1)
s2  = s1  | (s1  >> 2)
s4  = s2  | (s2  >> 4)
s8  = s4  | (s4  >> 8)
s16 = s8  | (s8  >> 16)
s32 = s16 | (s16 >> 32).
```

After the stages with distances 1, 2, ..., d, where d is a power of two, every original set bit has spread to all positions from zero through 2d - 1 below it, clipped at bit zero. The first stage covers offsets 0 and 1. Each next doubled shift contributes the adjacent range of the same length, proving the statement by induction. The final d = 32 stage covers all 63 lower positions, and logical shifts cannot create a bit above h. Thus the result is exactly the set of positions 0 through h:

```
s32 = 2^(h + 1) - 1.
```

This formula also holds at h = 63: s32 is the largest unsigned64 word, not 2^64 represented in a word. Logical right shift gives s32 >> 1 = 2^h - 1, so subtraction produces exactly 2^h with no underflow.

The constant EVEN = 0x5555555555555555 selects even-indexed bit positions. If h is even, `highest_bit & EVEN` is 2^h and the shifted contribution is zero. If h is odd, the first contribution is zero and `(highest_bit >> 1) & EVEN` is 2^(h - 1). Consequently:

```
k = floor(h / 2),       0 <= k <= 31,
m = 2^(2k) = 4^k.
```

This is exactly the original C initialization `1UL << (__fls(N) & ~1UL)`. Its shift count is in 0..62, so the reference shift is defined. The HIA uses only fixed right shifts and does not import or execute a bit-scan helper.

The independent SMT mask reference is a descending table of the 32 powers of four, selected by unsigned comparisons with N. It does not repeat the smearing computation. Its interval check uses 66-bit zero extension for N < 4m because 4m can equal 2^64.

## 3. Root-prefix invariant

At the start of a nonzero-mask iteration, introduce a mathematical accepted prefix P and a stage k. The machine variables are x, m and y. The invariant is:

```
0 <= k <= 31,             m = 2^(2k),
0 <= P < 2^32,            P is divisible by 2^(k + 1),
x = N - P^2 >= 0,         y = 2^(k + 1) * P,
P^2 <= N < (P + 2^(k + 1))^2.
```

Initially P = 0, x = N and y = 0. The lower bound is immediate. Since h is 2k or 2k + 1, N < 2^(2k + 2) = (2^(k + 1))^2, which establishes the upper bound. Alignment of zero is immediate.

Define D = 2^k. The same square interval, expressed as a bound on the residual x, is:

```
0 <= x < 4DP + 4D^2.
```

This expansion is exact over mathematical integers. The SMT induction queries use this linear form separately for each of the 32 constant values of D; they do not ask a solver to discover a nonlinear square-root invariant.

## 4. One round chooses exactly the next root bit

The original C computes b = y + m and then halves y. The HIA computes the same trial before the branch and carries the already halved value through both successors.

With the invariant:

```
trial = y + m = 2DP + D^2 = (P + D)^2 - P^2.
```

Thus the unsigned condition x >= trial is equivalent to N >= (P + D)^2. Let a be 1 when the condition is true and 0 otherwise. The mathematical updates are:

```
P' = P + aD,
x' = x - a * trial,
y' = (y / 2) + aD^2 = DP + aD^2 = D * P'.
```

Here y is even because y = 2DP, so the HIA logical shift by one is exact integer division. On acceptance, the branch guarantees the subtraction is nonnegative. On refusal, x is carried unchanged. In both cases x' = N - (P')^2.

For acceptance, the old upper bound is N < (P + 2D)^2 = (P' + D)^2, and the branch gives the new lower bound. For refusal, P' = P and x < trial gives N < (P + D)^2. Therefore both branches establish:

```
(P')^2 <= N < (P' + D)^2,
0 <= x' < 2DP' + D^2,
y' = D * P'.
```

The comparison is non-strict on acceptance. Replacing >= by > would reject the exact square threshold, already at the first round for N = 4.

## 5. Induction to the next stage and termination

For k > 0, m >> 2 equals 2^(2(k - 1)). P was divisible by 2D and P' differs by zero or D, so P' is divisible by D = 2^((k - 1) + 1). The new y and the new square interval are exactly the invariant for stage k - 1.

For k = 0, D = 1. After this round, m >> 2 is zero, y' = P', and:

```
(P')^2 <= N < (P' + 1)^2.
```

The next iteration test reaches the result block and returns y'. This proves the floor-root result, including N = 2 and 3, whose initial mask is already one.

The initial k is at most 31 and each nonzero-mask iteration reduces it by one. There are exactly initial_k + 1 nontrivial rounds, hence at most 32. This bound comes from the mathematical mask sequence; no arbitrary runtime counter, case limit or new HIA condition is added.

N = 0 and N = 1 use the early return and satisfy the same floor-root specification directly.

## 6. Every machine operation is in range

The original C arithmetic uses unsigned long. Unsigned wrap would have defined C semantics, but the reachable-state proof below shows that no trial or accepted update needs that wrap. Therefore HIA wrap operations agree with ordinary arithmetic on reachable states.

From P^2 <= N < 2^64, P < 2^32. The accepted prefix P' has the same bound from its new lower square bound. It also follows directly from P's alignment: the largest allowed multiple of 2D below 2^32 is 2^32 - 2D, so adding at most D remains below 2^32.

At k = 31, divisibility of P by 2^32 and P < 2^32 force P = 0. Consequently y = 0, m = 2^62 and trial = 2^62.

At k <= 30:

```
y = 2^(k + 1) P < 2^63,
m = 2^(2k) <= 2^60,
trial = y + m < 2^63 + 2^60 < 2^64.
```

The accepted subtraction is guarded by x >= trial and therefore cannot underflow. The updated y' = D P' is below 2^63; at the exceptional k = 31 acceptance gives y' = 2^62, also in range. A refused update is even smaller.

Initialization's highest-bit subtraction is nonnegative as shown above. OR and AND stay within the word. All HIA shift operands have type u64, and every shift count is one of 1, 2, 4, 8, 16 or 32. None is negative or reaches 64. Thus every legal input terminates without trapping, while the original language's declared trap effect is retained.

There is no signed arithmetic in this public C function and no unproved signed-overflow equivalence. The conclusion is specific to LP64 and these original statements; it does not qualify other helpers or configurations.

## 7. Source and ABI correspondence

The eight source blocks are start, return_small, initialize, iteration, trial, accept_bit, advance and result. They contain 38 typed instructions and eight terminators: three branches, three jumps and two returns. These are plain-text source observations, not a claim that a HIA validator or compiler ran.

The source relation preserves the complete original C function declaration and balanced body, ending with its final newline before EXPORT_SYMBOL(int_sqrt). It also preserves the complete original C file, the Linux math declaration, x86/generic __fls definitions and the x86 word-width header. No newline-only or inferred C fragment is used as a function binding.

The external name remains exactly int_sqrt. It takes one 64-bit scalar argument and returns a 64-bit scalar under the x86-64 SysV ABI, even though its numeric range is only 0..2^32 - 1. There are no borrowed arguments, aliases, memory roots, imports or source calls.

Original type code u64 is 1; effects(trap) encodes as 8. The view-profile contract field remains 1 without imposing a memory contract on scalar arguments. The complete predicted metadata is:

```
32-byte HIALVW01 header + one 320-byte record = 352 bytes.
```

The record has kind 2, arity 1, result type 1, first parameter type 1, effect mask 8, symbol index 2, source call count 0 and contract 1. All unused slots/name bytes are zero. The original exporter still emits its internal wrapper-to-body call; zero source calls and zero external relocations do not mean zero machine CALL instructions.

The existing graph's separate effect allowlist is not modified. This new scalar component's observer will use the original generic reader with its exact effect-8 descriptor.

## 8. Independent counterexample queries and negative controls

The frozen SMT file contains 42 proposed queries:

- Five bit-vector queries cover the independent initial-mask reference, one-hot/even/interval mask properties, 32 exact two-bit mask advances, the local HIA/C unsigned-word round, and the early 0/1 return.
- Thirty-two fixed-stage integer queries cover every k in 0..31. Each quantifier-free query admits arbitrary aligned P and residual X satisfying the expanded root interval. It asks for a counterexample to the next interval, prefix alignment, prefix/result bounds, nonnegative guarded residual, trial range and y' = DP'. At k = 0 it additionally checks y' = P'.
- Five deliberately wrong alternatives have fixed SAT witnesses: omitting the preceding-even bit at N = 8, using > instead of >= at N = 4, adding the accepted mask before halving at N = 4, advancing mask 4 by one bit, and returning zero for N = 1.

Only constant multiplication appears in the integer queries. Squares and the bridge N = P^2 + X are established by the exact algebra in Sections 3-5. The SMT file does not silently assume a solver has verified the unbounded loop or a symbolic nonlinear square-root expression.

The 37 expected UNSAT and five expected SAT statuses, including the five fixed witness tables, remain a plan. A future run must bind the exact solver binary/version and source bytes; preserve all stdout, stderr, exit and resource results; and reject unknown, timeout, missing/reordered responses or an unexpected witness. Negative controls never change the frozen HIA or compiler.

## 9. Remaining executable checks

The next original-compiler observer is a separate SOURCE_ONLY artifact: two exact-source invocations of the unchanged 810457-byte ordinary58c compiler, with the existing 120-second limit for each. It must compare the complete object/stdout bytes and all 352 metadata bytes, the single exported symbol, source type/effect/contract and zero external relocations.

A future independent native C check may call the exact unsigned-long prototype and compare to a division-based or binary-search floor-root oracle that avoids multiplication overflow. Useful cases include 0/1, every bit boundary, exact squares and immediate neighbors, and the upper domain boundary. Finite native tests establish ABI behavior at those observations; they do not replace the complete mathematical induction.

This package claims no actual compiler result, SMT result, native stack result, live kernel replacement, SMP behavior or boot integration.
