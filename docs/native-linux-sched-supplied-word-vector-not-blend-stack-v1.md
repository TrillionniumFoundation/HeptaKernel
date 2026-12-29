# Existing anonymous NOT/blend mathematical provider: actual host guard

This test leaves the exact numerical candidate and original typed provider unchanged. Two cold identical objects and opposite link orders are verified against their historical digests. The original C corpus is not rerun. The isolated actual host test uses unchanged 16 KiB pthread stack and 4 KiB volatile reserve along with a read-only anonymous 12 KiB copied numeric input mapping, guard pages, fixed output and no-write canaries. No actual bitmap, permission/resource choice, system state, hardware or device is involved.

Both actual guard attempts pass all 58 representative value/refusal rows, including two stack-guard, two input-guard and one read-only-input write fault control each. **Overall HOLD:** the unchanged strict static decoder proves SP excursion 5952 and engineering formula 21976 > 16384 in both link orders. Actual host guard PASS does not substitute for that conservative bound. No threshold changes or real kernel/production adoption.

Replay:
```
python3 tests/test_linux_sched_supplied_word_vector_not_blend_stack_v1.py \
 --compiler /path/to/compiler --source-bundle /path/to/pinned-bundle \
 --build /path/to/empty-output
```
