# CRC16 source argument

## Exact one-byte transition

Let a state be an element of GF(2)^16 and a byte an element of GF(2)^8. The original table transition is (state>>8) XOR table[(state&255) XOR byte]. Every one of the original256 table entries is checked against eight right-shift feedback steps with reflected polynomial0xa001. The implemented loop applies those steps to state XOR byte.

Both transitions are GF(2)-linear in the24 input bits: shifts, XOR, bit projection and fixed-polynomial feedback are linear. Equality on zero and all24 basis vectors therefore establishes equality for all2^24 one-byte inputs, conditional on the specified exact-width operations. A separate long-division construction reverses the16-bit state and8-bit byte, divides state*x^8 XOR byte*x^16 by x^16+x^15+x^2+1, then reverses the16-bit remainder. Its highest input degree is23, so the supplied uint64_t oracle has no overflow.

The public seed mask removes all high16 bits before either the empty return or a first load. Thus every original Linux u16 state is represented exactly; wider carriers have explicit narrowing behavior. If the incoming state is below2^16, the shifted state is below2^15 and polynomial0xa001 is below2^16, so every feedback result remains below2^16 without a later truncation.

## Buffer induction and termination

The outer loop starts at index0 and loads only when index<length. Its increment is reached only there, so the new index is at most length and cannot wrap even when length is SIZE_MAX. Each byte has exactly eight feedback steps; remaining decreases only while positive. Induction over the finite buffer applies the identical one-byte transition and proves the identical final raw state.

The readable view is never written and no mutable borrow is introduced. A zero-length view exits before any load. Each byte is consumed in increasing address order and no wider or alignment-dependent access is used.

## Continuation and limits of evidence

For any valid adjacent messages A and B, applying the recurrence to A concatenated with B equals applying B to the final state of A. Source induction gives this composition identity for every finite message. The fixture independently checks both segment prefixes and concatenated results, rather than accepting composition alone.

The argument is conditional on HIA operation semantics, compiler correctness and valid caller-provided backing. Source arithmetic does not execute the HIA or validate an ELF. The finite fixture is additional behavioral evidence once actually run; it is not a whole-system or caller-ownership proof.
