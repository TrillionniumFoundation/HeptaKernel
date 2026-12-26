# Ordinary math buffer-side alternate v19buffer

43 replacement objects/49 exact original objects, 221 unchanged ABI,
223 typed edges and 514 actual PLT32. All 199 ordinary scalar planning
gates still pass. Two caller-owned numeric multiply-shift packet HOLDs
close: unsigned raw6160→3856 (22600→15688), signed raw6112→3616 new14968. 8 buffer
HOLD remain; original formula 3*(raw+8)+4096<=16384 unchanged.

Original scalar alternatives directly use exact canonical wide product
high/low, preserving the original shift selector and signed two's
complement absolute magnitude and sign projection. Pure shift combine
helper receives numeric high, low and count, avoiding an extra call
frame along the canonical product path. Existing old source/object pins
outside this alternate remain unchanged. Packet profile validation
factored into a pure helper: original mode/shape/width/c=0 checks,
original native <=127 and fallback alias/count restrictions, original
signed strict MIN and negative magnitude2^63 refusals. No changes to
original wrap values or invalid/no-write distinctions. No actual kernel
buffer/address/hardware/control or privilege operation.

Full unsigned original115300 rows native128/fallback GCC O0/O2/UBSan,
old and three new native variants, independent exact integer model,
historical transcript 516906cf9be60318666f18ece804fa35c26ea5bf0a65ed4846ceab4e2a6178be.
Five actual compiled mutants, original seven UB controls and typed
mismatch/missing product controls retained. Original fallback alias
shift128 remains its defined value, not mathematical shift128.
Full signed original151152 strict/wrap profile rows, 1548/1620 strict
UB cases retained, old/new and GCC profiles equivalent to
5ebc249acf2e72c83eaac044f4b628c73c510f35a74060bbf4ce0622e5688bde.
Five compiled mutants and original strict UBSan/wrap nonfailure controls.
Canonical product provider original identity retained; new candidate
explicit typed dependencies on both product high/low, missing and wrong
typed product refused.

Actual host C guard unsigned115374 and signed154388 rows per new
forward/reverse/original, 809286 positive native calls aggregate zero
mismatches, 74 and 3236 no-write refusals per respective order.
Each actual16KiB user-space pthread plus4KiB verified caller reserve,
both isolated guard pages, wrong expected exactly1. Original actual
positive not used to erase old conservative HOLD. Full221 existing
external C proof passes. Independent combined scalar v14 remains separate
immutable qualification, no claim of actual kernel stack/replacement.
