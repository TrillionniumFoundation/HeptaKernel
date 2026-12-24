# Non-acceptance larger host stack diagnostic

The exact old linked anonymous numerical shift graphs and exact frozen guard rows are reused. **This is not the original 16 KiB acceptance test.** Its original two SIGSEGV failures and strict 28312 engineering-bound HOLD are preserved unchanged.

In a separate diagnostic-only build, the eight 16384 stack-size literals in the host fixture are replaced with 65536. The caller reserve, read-only anonymous input, expected output rows, stack/input guard pages and candidate binaries remain unchanged. On that larger ordinary host stack both link orders complete 236 calls each, with two stack-guard faults, two input-guard faults and one read-only input write fault verified per order. This demonstrates observed stack-size sensitivity in this experiment, not an established precise failing address or root-cause proof. The original 16 KiB threshold has not been changed and is still HOLD. No actual bitmap, resource, permissions, hardware, system state, kernel execution or production acceptance.

Run:
```
python3 tests/test_linux_sched_supplied_word_vector_shift_stack_diagnostic_v1.py \
 --historical-build /path/to/exact-16KiB-guard-build --build /path/to/empty-output
```
