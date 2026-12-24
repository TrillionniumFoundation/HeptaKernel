# Original scalar box-number arithmetic: exact numeric domain

This qualification computes integer values only. Neither the original
nor native pack/unpack functions are invoked or built for this test.
No returned number is dereferenced or used to access a buffer, device,
register, packet, or real address. The existing PR #438 guarded
arithmetic/source and its earlier single pure numeric witness and
191 guarded no-write rows remain frozen and unchanged. No new
production export or bypass of that guarded implementation is created.

The original whole packing C and header files are locked. Extract
only the exact `calculate_box_addr` scalar function and its two quirk
definitions. The original scalar uses unsigned size_t arithmetic; the
name is historical, but here its return is solely an integer number.
For lengths n in 1..4096 and logical box b in 0..n-1, let
n=4k+r (0<=r<4), b=4g+j (0<=j<4). If g=k, then r>0 and j<r.
The low quirk bit does not enter this original scalar.

## Mathematical classification

When the original least-significant-group-first flag is set, the
initial group number is 4g and the final group size is 4 for g<k
or r for g=k. The within-group choice is j or G-j-1. Every result
is in [0,n) and the complete mapping is a permutation of the
supplied integer range.

With that flag clear, the initial group-number expression is
n-4(g+1), computed modulo the actual size_t width. The original
group size is 4 because n minus that intermediate equals 4(g+1)
in this bounded numerical domain. With the within-group little-endian
flag clear, the signed mathematical representative simplifies to
n-b-1; any intermediate modular wrap cancels. The final integer
is in [0,n) for every supplied b.

With the within-group little-endian flag set instead, the integer
representative is n-4(g+1)+j. It is nonnegative for complete groups
g<k. For the partial final group g=k, it is r-4+j. The negative
representatives occur exactly when j<4-r. Their count in a partial
group is min(r,4-r): 1, 2, 1 for residues 1, 2, 3 respectively.
The unsigned original returns the residue modulo actual word size.
This is a pure numeric in-range vs wrapping classification, not
authorization to use any integer as an address. In particular,
the existing candidate's out-of-view refusal is not to be weakened.

There are 1,024 occurrences of each residue class among lengths
1..4096. Only the two quirk combinations with least-significant-group
first clear and within-group little-endian set produce wrapping
integer results. The full finite domain contains 67,125,248 rows,
of which 8,192 are wrapping, 67,117,056 in the mathematical range.
For each width the original modulo residue is exactly the signed
representative modulo 2^width; the 32- and 64-bit numerical values
differ only in the negative-representative cases.

## Actual isolated evidence

The compiled scalar original C function and an independently
written closed formula were compared across the complete finite
domain on actual LP64 ELF64 and actual i386 ELF32 under QEMU
(O2 and UB trap: 67,125,248 comparisons per profile, zero
mismatches); O0 exhaustively covers lengths 1..128 (66,048 per
width). Both widths give identical aggregate wrap classifications.
No packet, buffer or device code is included. Unsigned arithmetic
does not itself become C UB because the resulting integer is outside
the mathematical range.

A disposable native HIA arithmetic-only test object reuses the exact
private scalar helper excerpt from the frozen #438 source. The
original HIA packing routines are not built into that test object.
414,936 sampled scalar rows match actual LP64 original C and both
cold HIA arithmetic images, including all 8,192 wrapping cases in
the declared finite domain. The true i386 full C evidence separately
checks the width-specific formula. The sampling does **not** turn
the mathematical scalar value into a memory access. This does not
qualify a new unguarded packing provider or native i386 HIA.

```
python3 -B tests/test_linux_supplied_packing_box_numeric_proof_v1_native.py \
 --source-bundle EXACT_SOURCE_BUNDLE --compiler PINNED_COMPILER \
 --qemu-i386 PINNED_QEMU --build NEW_BUILD
```
