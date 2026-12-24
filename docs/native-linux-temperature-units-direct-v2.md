# Direct per-function copied temperature unit candidates v2

The original units.h eleven distinct functions now have eleven distinct
native entry points, avoiding the full v1 dispatcher calling a second
full validity dispatcher. Mode 0 returns definedness, mode 1 returns
the corresponding numeric signed-long bit pattern. Any other mode
returns zero. A caller must obtain the explicit definedness result before
using the value; zero is also a legitimate unit-conversion result. Every
entry checks the exact original signed intermediate domain even in value
mode. No sensor, device, actual system or configuration is accessed,
and no default/production path changes. V1 remains immutable and its
full value dispatcher remains strict stack HOLD.

The exact upstream source, original arithmetic model, signed divide
provider, and all of the original C fixture are unchanged from
`native-linux-temperature-units-values-v1`. V2 is a new object and
symbols, not a claim that the v1 machine object changed or passed.
Actual old dispatcher object and provider separately rebuild twice,
match the exact recorded object hashes, and the old typed graph is
actually admitted again. Original C and independent signed sequential
model remain exact and unchanged.

All old 40,821 rows are replayed with 81,642 actual old HIA calls.
40,818 are applicable to each direct original-function symbol; three
invalid old dispatcher opcodes have no direct symbol and are explicitly
not claimed as new native calls. New direct entries execute two modes
per applicable row plus 22 invalid-mode controls: 81,658 actual calls.
30,481 original defined C UBSan rows agree; 10,337 direct undefined
rows refuse before original UB. Eleven actual original signed overflow
UBSan controls fail, nine actual compiled semantic mutants detected
(including same-ABI wrong provider), three bad graphs refuse without
output writes. New typed gate24 accepts two objects, 18 ABI records,
four relocations. Old graph remains two/nine/one. All actual loaded
new text bytes equal linked bytes.

**All 11 direct-entry conservative stack gates pass unmodified 16 KiB
capacity:** simple affine raw 1,144 / conservative 7,552; offset
raw 1,480 / conservative 8,560; rounded raw 2,120 / conservative 10,480.
Maximum conservative headroom is assessed at the worst entry: 5,904
bytes. Actual protected 16 KiB pthread executed all 81,658 new calls,
including invalid modes, with 4 KiB verified caller reserve and two
guard faults. The inherited analyzer's scoped exact CQO/IDIV encoding
checks are unchanged from v1; no shared analyzer changes. The v1
dispatcher conservative bound 23,536 remains HOLD; direct-entry host
qualification does not establish actual kernel deployment or full
Linux rewrite acceptance.

```sh
python3 -B tests/linux_temperature_units_direct_v2_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-temperature-units-direct-v2.json`.
