# Ordinary math alternate v13

30 replacement objects, 62 exact original objects, 221 unchanged ABI
entries, 227 exact typed edges, 527 actual PLT32. Prior artifacts and
original graphs remain immutable.

Four independent ordinary scalar values no longer compute all flags
before selecting a value. Their original flags remain separately
computed without source changes. The new value preserves exact shape
validation and original refusal bits: power2 mask round bit0; roundup
bits0,1,4; ULL round bits0,1; div-round-up-pow2 bits0,1,3. Invalid type
shape or selector, normalized zero divisor and signed MIN/-1 are checked
as applicable before their canonical typed arithmetic operations.
Original permitted wrap/documentary flag behavior, signed conversion,
mask width and original mathematical-domain divergence remain separate.
No actual address, storage, device, allocator or kernel state operation.

Original full distinct suites all replay old native, new dual-order
native, independent model, original GCC strict/wrap and actual i386:
- power2 mask numeric 67584 / 66461 strict, i386 1280/1267;
  transcript bdbe4b650b436ef928fbedf35b428e8682e6606e436d523b7fa9f9045cd2b1fb.
- roundup 31670 wrap /30915 strict, i386 864/833;
  transcript 8081f44fd58514463d3d51be90b0e576ee7891d45a10c606ce1e84cde1ba74f4.
- ULL round 96960 /80817 wrap /80648 strict, i386 1200/1200;
  transcript 872bf48d268d11b8b48ebd94795ce49c86f1204cd961a9c1814dfd2925e65e48.
- div-round-up-pow2 36854 wrap /36455 strict, i386 1088/1080;
  transcript bc860afcc36e4758675fe513c69c001924db55ac74a85bd43bd275396cddbddd.
Each suite detects four actual same-ABI compiled semantic mutants;
original missing-provider and UB controls preserved. Unchanged external
C ABI all 221 replays both new order linked libraries.

New actual raw/conservative user-space bounds: 2560/11800,
2624/11992, 3248/13864, 2976/13048. Original conservative formula
3*(raw+8)+4096<=16384 unchanged. The four flag entries remain below
same gate. Independent combined guarded 290 scalar profile remains
separate; not actual kernel stack or production replacement.
