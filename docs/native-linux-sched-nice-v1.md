# Native Linux scheduler nice-value arithmetic V1

Pure scalar candidate, not an activated scheduler. The pinned Linux 7.3.4 source commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` supplies the original `sched_prio_to_weight` and `sched_prio_to_wmult` arrays and the four nice/priority/rlimit translations in `include/linux/sched/prio.h`. The Dot fetched both full upstream Git blobs, independently verified their Git hash and SHA-256, and extracted only the exact arrays; the checked-in original header is complete. Their provenance, fixture hashes, and original hashes are in `compatibility/native-linux-sched-nice-v1-source-lock.json`.

## ABI

`native_linux_sched_nice_values_v1(input:readbuf, output:mutbuf) -> u64` uses the ordinary disjoint userspace x86-64 HIA native ABI. Input exactly 16 bytes: LE u64 selector followed by a LE u64 value. Selector 0 accepts signed two's-complement nice -20..19; selector 1 accepts normal static scheduler priority 100..139; selector 2 accepts converted rlimit-style priority 1..40. Output exactly 40 bytes: five LE u64 words (signed nice bit pattern, static priority, rlimit nice, exact table weight, exact reciprocal weight). No input mutation. Wrong shape, selector, or range returns two's-complement -EINVAL and leaves the output untouched. This checked adapter's refusal policy is new; Linux macros themselves are unchecked. Upper bits are not silently truncated. These are unscaled weights; no task-level effective weight or nice-setting action.

Run:
```sh
python3 tests/test_linux_sched_nice_values_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-nice-replay
```
Add `--original /path/to/full/source/files` with the two exact files named `core.c` and `prio.h` to verify upstream full-body provenance and array extraction again. Without it, the checked-in extracted arrays and full header are hash-checked. Compiler SHA-256 is fixed to f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07, the previously qualified native disjoint toolchain. The ordinary tests build two exact equal objects and GCC O0/O2 original C reference libraries; compare all 120 valid mode/value combinations and thousands of invalid inputs against a separate Python model; test nonaligned guarded buffers, invalid lengths, and compiled arithmetic mutant detection. No live Linux scheduler action, default policy, hardware, or production behavior is modified or verified. No credit is taken for runqueue operations, priority inheritance, deadline or RT tasks, PELT, fair entity placement, or kernel-level adoption.
