# Copied abstract single-linear-range integer values

Six isolated numerical functions implement count, maximum, query by
index, low/high query by value, and within-range query by value.
Inputs are explicit copied u32 minimum, index bounds, step and
query values. These are abstract numbers: no actual selector,
regulator, voltage, device, register, address, configuration,
permission or state is accessed or changed. No range array or
production path is implemented or changed.

The exact original six functions and struct in Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`
`lib/linear_ranges.c` and header are byte-locked together with the
original ceiling-round macro. The count uses an explicit copied
presence input (0/1) instead of a real pointer; 0 simulates original
null count and values outside 0/1 refuse as UINT64_MAX. Original
non-null count, maximum and selector arithmetic preserve all u32
wrap and original branch precedence, including reversed index
bounds, wrapped maximum, zero step and wrapped round-up numerator.
No assumed monotonicity is substituted for the original arithmetic.
Count/max/within return ordinary u32 values encoded in u64.
Get/low/high encode success in bit 32, found (low/high only) in
bit 33, and the resulting u32 number in low bits. Original C
private fixtures assert that error leaves the output canary
untouched and sets low/high found false. A native failure returns
zero without any actual output pointer or state mutation.

Shared original #442 u64/u32 scalar division provider is recompiled
twice and exact independent object SHA matches. Actual gate24 two
objects/nine records/three relocations. 33,150 actual HIA calls
agree with independent wide arithmetic, 30,062 also match original
C UBSan calls, 3,088 invalid presence-input adapter rows excluded.
Actual original low/high error rows 2,299/2,238; 3,535 max-range
wrap cases. Ten actual compiled semantic mutants (including accepted
wrong shared division provider) detected; three malformed graphs
refused without writing output. Actual loaded native text checked.

Six raw/conservative stack measurements: count 1,032/7,216, max
1,560/8,800, get 1,064/7,312, low 2,152/10,576, high 2,200/10,720,
within 2,040/10,240, all <=16,384. Exact register DIV stack
decoder extension is restricted to 48f7f1 rcx with nonmatching
memory/stack-register forms refused; shared analyzer unchanged.
Actual protected 16 KiB host pthread replayed all 33,150 native
calls with 4 KiB caller reserve and two guard faults.
Full Linux deployment and production integration remain HOLD.

```sh
python3 -B tests/linux_linear_range_copied_values_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
