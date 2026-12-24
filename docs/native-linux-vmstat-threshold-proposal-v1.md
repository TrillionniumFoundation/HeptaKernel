# Native copied VM statistic threshold mathematics

This independent two-function HIA value candidate implements original
Linux 7.3.4 `calculate_normal_threshold` and
`calculate_pressure_threshold` from `mm/vmstat.c` at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
No actual CPU count, zone, VM statistics, threshold setting,
configuration, allocator, lock or production state is accessed
or changed. The exact original C bodies execute on copied local
values and fixture unsigned CPU-count getter only.

Normal scalar input: managed pages u64, copied CPU count u32.
The original 4096-byte page scope gives managed>>15 assigned
to signed int, then original fls(unsigned int) sees the low
32-bit pattern. It computes 2*fls(cpus)*(1+fls(mem)), capped at
125. CPU count zero is source-defined (returns zero) in this
pure copied-input calculation. The original existing native
fls32 provider is reused unchanged through an actual typed import.

Pressure scalar: low and min raw watermarks, boost, copied
nonzero u32 CPU count. Original low/min helpers each add boost
with unsigned wrap, then unsigned difference narrows to int.
Its division by the original **unsigned int** num_online_cpus
therefore sees the low 32-bit unsigned distance, even if
the preceding signed narrowing was negative. The quotient cast
to signed int may itself be negative, after which original
max(1,...) and min(125,...) apply. The candidate uses an exact
32-bit long division; remainder < divisor <=UINT32_MAX ensures
doubling plus next bit fits u64. Bad domain, and zero divisor
in the pressure function, refuse with UINT64_MAX rather than
executing undefined C. Both native results are nonnegative int.

Reproduce:
```sh
python3 -I -S -B tests/linux_vmstat_threshold_proposal_v1_run.py \
  --core-compiler "$QUALIFIED_CORE" --compiler-dir "$QUALIFIED_DISJOINT_DIR" \
  --upstream-dir "$ORIGINAL_LINUX_FILES" --output "$NEW_ABSOLUTE_OUTPUT"
```

[Actual evidence](evidence/native-linux-vmstat-threshold-proposal-v1.json):
six complete original source blobs and twelve exact excerpts
lock original CPU-count type, normal and pressure functions,
watermark helpers, page shift, and fls. Existing native fls32
provider exact source and Git blob were checked and independently
executed for 10,005 native/original C/Python direct bit-length
cases. Actual typed gate24 admitted two objects, eight ABI
records, two relocations. Both formula exports execute 43,488
total native cases, including 26,194 normal and 16,836 pressure
actual original UBSan C cases, and 458 adapter refusals.
Nine compiled admitted caller semantic mutants plus one genuine
admitted wrong-fls-provider mutant were detected; three malformed
typed graphs left output canaries untouched.
A real protected 16KiB host pthread replayed all 43,488 rows
with verified 4KiB reserve and two actual guard faults.
Linked normal raw2248/conservative10864 and pressure
raw2296/conservative11008 both pass unchanged 16384-byte
bound. No actual kernel/IRQ or production threshold state
qualifies from this evidence.
