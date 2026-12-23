# Supplied-value Linux clock multiplier and shift

This independent HIA leaf implements the complete selected
`clocks_calc_mult_shift` function from Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The present candidate is a source-only preparation. Source controls must run
only after the exact request is reviewed. No compiler, decoder, gate, native
load/call, hardware clock read, syscall connection, guest or default-runtime
qualification follows from this document.

## Interface and errors

The only export is `native_linux_clock_mult_shift_v1`.
It takes `raw_from:u64, raw_to:u64, raw_maxsec:u64, output:mutbuf`
and returns u64. Each scalar is reduced modulo 2^32. The output must have
exactly eight bytes. Success returns zero and writes two little-endian u32
fields: multiplier at offset 0 and shift at offset 4.

An invalid output length is rejected first. Normalized source frequency zero
is rejected next. Both return raw u64 -22, 18446744073709551594, with the
entire output and its surrounding allocation unchanged. Zero target frequency
and zero maxsec remain valid. Linux divides by zero for source frequency zero;
this leaf's EINVAL is an explicit extension of that undefined input domain.

The declared record has parameter codes [1,1,1,7], result code 1, effects
write/trap (mask 12), contract 1 and five flattened words. That shape is
identical to the pinned original cyc2ns scalar/view ABI. There are no imports,
retained views, state, allocation or external calls. The caller supplies one
exclusive resident mutable byte view. Byte accesses impose no extra alignment.
The eight stores are not a hardware-atomic transaction; memory faults and
concurrent mutation are outside the supplied-view contract.

## Exact Linux search behavior

Let f, t and r be the three normalized u32 inputs, with f nonzero. Define

- h = floor(r*f / 2^32);
- a = 32 - bit_length(h);
- q(s) = floor((t*2^s + floor(f/2)) / f), for s from 32 down to 1.

The first s whose q(s) is below 2^a wins. If no s succeeds, Linux exits its
loop with s equal to zero while retaining q(1). This leaf therefore publishes
low32(q(1)) and shift zero. It never recomputes a quotient for s=0. Narrowing
the quotient before testing the accuracy limit also changes Linux behavior.

For example, f=1, t=4294967295, r=0 returns multiplier 4294967294 and shift 0.
Recomputing at shift zero would incorrectly return multiplier 4294967295.
With f=t=r=4294967295, a is zero, all nonzero quotients fail, and the final
pair is (2,0). A zero target still produces (0,32), even when a is zero.

The selected C arithmetic is unsigned throughout. The product r*f is at most
(2^32-1)^2. The largest shifted-and-rounded numerator is
(2^32-1)*2^32 + floor((2^32-1)/2), strictly below 2^64. Accuracy lies in 0..32,
trial shift lies in 1..32, and every checked shift is below 64. No signed
overflow/compiler-flag assumption is needed.

## Complete divider derivation and termination

The sole private function carries the nonzero u32 divisor through the original
64-round ktime-units long-division structure. Fifteen explicit old/new text
edits parameterize the original fixed-1000 function. Reversing all fifteen
restores the complete original function; restoring that function into the
pinned 5,278-byte fixture reproduces its whole original bytes, including the
other three unchanged functions.

After processing the top 64-i dividend bits, quotient*divisor+remainder equals
dividend>>i and 0 <= remainder < divisor. The next trial remainder is below
2^33. The processed prefix and quotient fit u64, so all wrapping operations
coincide with the corresponding unsigned arithmetic on the defined domain.
Exactly 64 rounds use shift indices 63 down to 0. No division opcode or new
compiler capability is introduced.

Every edge is checked for exact u64/usize/u8/bool/mutbuf parameter types by the
actual-text interpreter. Its permitted operation set contains only operations
present in the leaf and explicit semantic-mutant alternatives. Local calls are
acyclic and have at most two active frames. Cyclic blocks use finite fuel:

- A divider executes 904 + 3*k instructions, where k is its number of
  subtraction steps. Its maximum is 1,096 instructions and 195 block visits.
- The public path executes 63 + 7*m + 9*t + 5*f instructions outside the
  dividers, where m <=32 range iterations, t <=32 trials and f <=32 failed
  trials.
- A conservative transitive ceiling is 35,807 instructions and 6,374 blocks.
  The interpreter refuses to raise either bound.

These are source-text bounds. They are not compiled machine-stack bounds.
The published stack policy and compiler/gate contracts remain unchanged.

## Locked sources and independent controls

The source lock contains eleven complete Linux files: clocksource.c, its
declaration header, x86 and generic div64.h, and seven integer/word-size headers.
The semantic target is x86_64 LP64, CONFIG_64BIT with the 64-bit do_div branch.
This selected semantic closure is not a complete Linux build/translation-unit
closure. Fourteen author pins additionally include the original HIA fixture,
the original three-scalar/view ABI and the unchanged Disjoint toolchain lock.

The author deterministically emits the HIA, ABI and Linux lock. Complete source,
document, pin-byte and mode changes are refusal controls. The fresh private
source root has 24 explicit files; no whole-checkout recursive snapshot is
required by the source tests.

The independent Python oracle uses arbitrary-precision multiplication,
bit_length and rational candidate quotients. It does not execute or translate
the HIA divider. The original deterministic 2,178-row draft corpus and reference
are preserved byte-for-byte. The candidate adds:

- 20 hand-derived literal pairs, checked at all eight output offsets;
- full allocation/prefix/suffix comparison for every corpus row;
- all 33 accuracy values and returned shifts 1..32 plus shift-zero fallback;
- 81 private-divider boundary pairs, including all 65 loop states per pair;
- 16 parsed actual-HIA semantic mutants, three separate wrong-algorithm
  witnesses, and 18 typed-parser refusals;
- exact instruction-count checks and lower-fuel refusals;
- full-u64 alias, zero/error-priority, argument-type and immutable-input checks.

There are ten author/source methods and fourteen behavior/interpreter methods.
Their planned count is not an execution result. A reviewed outer driver will
retain the original requests, authoritative terminal, complete stdout/stderr,
all observations and exact before/after source bytes/modes. That driver blocks
subprocesses, native loads, networking and writes outside its fresh evidence
directory. Future ordinary object/native integration is a separate task.
