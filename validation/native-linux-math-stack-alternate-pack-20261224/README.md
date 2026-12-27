# Independent lower-stack ordinary math alternate

The historical v15 graph, 92 original objects, original catalog,
original DSO and historical receipts remain unchanged. This alternate
replaces two objects only in a separate output directory; the file name
of the DSO stays the same solely to test an unchanged external
ordinary C consumer's dynamic ABI. Its identity differs, and it must
never be substituted for the qualified historical v15 SHA in a receipt.

## Source argument

The old power-literal helper first normalizes the selected promoted
type and invokes a generic typed ilog2 projection. At its two call
sites the value is already normalized, and the mode is exactly literal.
The alternative therefore tests signed negative/<2 directly and
invokes the already-qualified zero-based FLS provider only for a
positive value >=2. A negative value is detected by normalized sign
extension and original kind 4..7 (the bool kind is always 0 or 1).
For the upper route, the already-existing promoted difference
calculation and special n=1 route are unchanged; the extra 1 in
the literal exponent is supplied explicitly. Lower route offset is
zero. The resulting exponent is identical to the old literal projection,
including signed zero upper=2, unsigned zero upper and original signed
n-1 wrap flags. The original flags and dynamic routes are unchanged.
The full old C and HIA fixture ran with an identical transcript.

The integer log alternative leaves every interpolation operation,
all buffer contracts and 64 packed leaf constants unchanged.
It splits the old balanced 256-entry selection tree into four functions
over [0,64), [64,128), [128,192), [192,256). The caller's index is
always masked to 8 bits, so the dispatch selects exactly the old
subtree, with the same absolute index and the same two-bit lane unpack.
No numeric lookup value or warning behavior changes. The original
130,199-row suite, all C profiles, cold machine object, mutants and
buffer refusal tests ran with the identical transcript.

The new ordinary DSO reuses 90 fixed original object bytes and compiles
the two candidates twice. It retains all 221 signatures and checks the
new caller's typed edge and actual relocations. The original all-export
fixture is invoked from the independent C compiler consumer with an
unchanged source hash and all 291 actual calls.

## Reproduction and boundaries

Use the historical v15 exact pack materialization, historical source
checkout and compiler identities from its build receipt. Execute the
candidate-specific comparisons first, then build.py REPO OLD_PACK
NEW_EMPTY_PACK COMPILER (NEW_EMPTY_PACK must not exist). analyze.py
NEW_PACK V15_CLOSURE V15_CHECKOUT EXTERNAL_FLS_SOURCE repeats the original
narrow fixed-frame decoder; c_abi.py NEW_PACK ORIGINAL_ALL_EXPORT_RECEIPT
repeats the identical ordinary C fixture. The independent cross-pack
consumer's guarded host gate was independently re-run in PR #434,
commit b01eb2a27916a95cd0c8c1c232bdde969d716ba8,
docs/evidence/native-linux-ordinary-combined-scalar-alternate-v1-20261224.json
(blob 3be419891066b93f76e5a85a9a9fe83cace3cc55). The unchanged 290-symbol
consumer/fixture passed all 5238 cases for each of four extension/alternate
link-order combinations (20,952 actual calls, zero differences) at the
original 16KiB+4KiB host provision, with both guard and canonical loader
observations. Two exact old math controls still fault with SIGSEGV.
This closes the observed host gate, not the separate conservative bound.

This is ordinary user-space candidate evidence only. The original
16KiB+4KiB host guard is not loosened, and the historic 32KiB user-space
guard does not substitute for it. The conservative 3x native stack
plus 4096 reserve planning threshold still remains unmet for 60 of 221
exports: the new maximum native stack-pointer bound is 7184 bytes.
The original kernel stack, other targets, interrupts and actual
production integration are not qualified by these results.
