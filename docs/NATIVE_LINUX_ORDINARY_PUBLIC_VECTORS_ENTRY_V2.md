# Expanded opt-in public numeric vectors

Use the same verified clean replay, upstream input and new output arguments
as the original standalone entry, with `make -f
tools/ordinary-public-vectors.mk verify-expanded`. The original explicit
`verify` target still selects its unchanged v1 lock and has been actually
regression-tested.

V2 additionally executes the exact public GENMASK 64/128-bit numerical
test bodies. There are 15 native-backed original numeric functions and
1,401 native-backed assertions per positive arm (ffs, bitfield, masks),
plus 11 C-only original GENMASK_INPUT_CHECK assertions. Fourteen original
C static type assertions and the optional negative macro compilation are
actual host compiler checks, not native numerical or kernel KUnit
acceptance. All 104 fixed binary artifacts and the original frozen
ordinary raw-evidence review are rechecked before testing.

The real expanded entry passed, independently refused the same copied
tampered corpus and missing clean proof receipt, and retained the original
v1 behavior. Neither entry changes a default target or the production
kernel; historical stack gates and whole Linux HOLD are unchanged.
