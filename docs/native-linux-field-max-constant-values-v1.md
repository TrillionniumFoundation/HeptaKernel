# Original public FIELD_MAX constant-mask arithmetic

The isolated existing scalar field-shape candidate and exact
canonical unsigned division object are independently regenerated;
no new HIA source or duplicate implementation. This additional
original source comparison specifically covers the uppercase
constant-only public FIELD_MAX mathematical result, distinct
from prior lowercase field_max/field_mask/field_multiplier
and dynamic copied mask arithmetic.

The original exact FIELD_MAX, compile-time constant-mask checks,
type casts and compiler assertion macros are source-locked.
The original macro internally passes its literal zero dummy
arguments to its checks; this fixture uses only abstract
unsigned integer masks and does not access any actual register,
field, address, memory, permission, state or hardware.
FIELD_FIT, modification, encoding and real field access
are not implemented or tested here.

Original C O2 UBSan compiles and executes 2,780 actual
literal results, all legal contiguous nonzero masks for
unsigned 8/16/32/64-bit literal types (including each
type-specific original return type checked at compile time).
Original literal zero, noncontiguous and nonconstant compile
controls each actually reject. 5,285 real HIA shape-mode
calls match an independent mathematical model, including
2,505 explicit zero/noncontiguous refusal cases. Those
invalid original macro domains are not executed as C values.

Two actual compiled semantic mutations detected (including
same-ABI wrong division); three malformed typed graphs refused
unchanged. Existing exact two-object/eight-record/one-relocation
graph, loaded machine text independently checked.
Transitive raw 2,088 -> conservative 10,384 <=16,384;
actual protected 16 KiB host thread replays every case with
4 KiB caller reserve and two guard faults. No whole Linux
or production acceptance claimed.

```sh
python3 -B tests/linux_field_max_constant_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --output /absolute/new/output-directory
```
