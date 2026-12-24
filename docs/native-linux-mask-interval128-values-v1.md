# Copied 128-bit numerical mask interval

Original pinned Linux `GENMASK_U128` extends the earlier
8/16/32/64 ordinary scalar interval coverage. This candidate
returns either the low or high u64 half of the explicit abstract
128-bit value; it does not claim an HIA 128-bit register or
native i386 HIA implementation. Mode 0 is the low half, mode 1
the high half, and any unknown mode or illegal interval returns
zero. A legal interval may have a zero selected half; the inputs
identify the adapter domain explicitly.

The caller partitions the abstract interval at 64 and reuses the
exact previously qualified fixed 64-bit interval provider. It
never reads or writes an actual bitmap, field, register, memory
address, device, configuration or live kernel state.

Original O0 and O2 C UBSan builds use the exact prior locked macro
source and genuine `__uint128_t` arithmetic.
37,879 actual HIA calls include 16,512 defined half calls for
every 8,256 distinct legal interval, including 8,192 calls
crossing 64, and 21,367 explicit adapter refusals. 33,024
actual original C calls and independent integer summation agree.
Three invalid original literal builds rejected and three valid
edge literal builds accepted. Six compiled semantic mutants
detected, including a wrong same-ABI interval provider; three
malformed typed graphs refused with untouched output.

Actual typed graph has two objects, three records, one relocation.
The previously qualified provider source and machine-object
identity are independently checked; exact loaded linked text
verified. Transitive raw stack 2,648 -> conservative 12,064 <=16,384;
actual protected 16 KiB host thread replays all calls with 4 KiB
caller reserve and two guard faults. Full Linux, real kernel
call-chain and production remain HOLD.

```sh
python3 -B tests/linux_mask_interval128_values_v1_run.py \
 --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
 --compiler-dir /path/to/qualified/disjoint \
 --upstream-dir /path/to/pinned/source/files \
 --output /absolute/new/output-directory
```
