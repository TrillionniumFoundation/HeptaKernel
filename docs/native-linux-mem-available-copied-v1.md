# Native copied memory-availability statistic (isolated candidate)

The five unsigned 64-bit inputs are already-copied free pages, reserve pages,
aggregated file-cache pages, aggregated reclaimable pages, and aggregated low
watermark pages. This is a **numerical statistic**, not an allocation decision,
system query, syscall, memory-page operation, or production owner. It cannot
read live counters or configuration; no default path changes.

The original `mm/show_mem.c::si_mem_available` is locked to Linux
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and committed byte-exact as a
fixture excerpt. The original C is compiled under UBSan with private scalar
components and a three-element private watermark fixture. Each supplied sum
is split into arbitrary components whose unsigned sum is exactly the supplied
aggregate. Only the original function is evaluated, without any live system
access. The HIA function computes the original unsigned modulo arithmetic
and the final LP64 two's-complement signed-long clamp at zero. This preserves
the original ordering and does not falsely clamp intermediate negative bits.

Actual replay in `docs/evidence/native-linux-mem-available-copied-v1.json`:
92,049 HIA machine calls, 92,049 original-C calls, and 92,049 independent
arbitrary-precision model evaluations agree; 51,376 return zero. The actual
native typed gate admitted one object/one record/no relocations. Nine real
compiled semantic mutations were detected and two malformed graph controls
refused. Exact loaded machine text was checked. Raw stack 1,096 bytes,
conservative bound 7,408 <= 16,384; actual protected 16 KiB host thread replayed
the entire corpus, validated 4 KiB caller reserve and two guard faults.
This is only a scoped host numerical result; kernel deployment and full Linux
acceptance remain HOLD.

Reproduce with the same qualified compiler and pinned upstream file:

```sh
python3 -B tests/linux_mem_available_copied_v1_run.py \
  --core-compiler /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint \
  --upstream-dir /path/to/pinned/source/files \
  --output /absolute/new/output-directory
```
