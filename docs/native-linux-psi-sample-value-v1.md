# Copied PSI fixed-point sample value (isolated arithmetic)

The explicit copied time and period inputs are unsigned 64-bit numbers.
Only the raw fixed-point sample is returned. No real PSI, CPU, scheduler,
timing, running average, event, or configuration is queried, read or modified.
No production path changes.

The exact two sample statements from pinned Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`,
`kernel/sched/psi.c::calc_avgs`, are locked together with the actual LP64
div_u64/rem implementation and FIXED_1 macro. The private C oracle observes
only the computed sample, not the subsequent average logic. Original
unsigned semantics are preserved: the dividend time*100 wraps before division,
period narrows to the low unsigned 32 bits, and the quotient multiplied
by 2048 wraps in unsigned LP64. A zero low-32 denominator is original UB,
including a nonzero 64-bit period which narrows to zero. It is refused
as UINT64_MAX before native division. Valid samples are multiples of 2048
modulo 2^64, so the refusal value is disjoint from all defined outputs.

The existing #442 div_u64 two-export provider is byte-exact from
`2eb12bf44eea393e64e5646906df77a485ec4b5e`, and the actual rebuilt object
matches the independently qualified hash. Actual gate24: two objects,
four typed records, one relocation. Seven real compiled semantic controls
(including one accepted wrong same-ABI provider) were detected and three
malformed graph controls refused without output writes. Three original
zero-low-word denominator processes fail actual UBSan division-by-zero.
74,749 native calls matched independent math, 64,230 additionally matched
original UBSan C, and 10,519 undefined-domain refusals bypassed C. 38,352
defined rows narrowed the period, 28,785 wrapped time multiplication, and
6,491 wrapped fixed multiplication. Actual loaded machine text checked.

The local stack audit accepts only the same exact unsigned register DIV
encoding 48f7f1 (div rcx) already independently examined; memory or
nonmatching register encoding refused; shared analyzer source unchanged.
Actual raw 1,704 and conservative 9,232 <= 16,384. Full real 16 KiB host
pthread corpus, 4 KiB verified caller reserve and two actual guard faults.
Full Linux acceptance and kernel deployment remain HOLD.

```sh
python3 -B tests/linux_psi_sample_value_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```

Actual receipt: `docs/evidence/native-linux-psi-sample-value-v1.json`.
