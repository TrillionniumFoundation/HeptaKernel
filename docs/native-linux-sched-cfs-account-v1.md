# Native copied CFS debit and decision-intent arithmetic

Pure ordinary userspace numeric projection of pinned CFS
`account_cfs_rq_runtime` and `__account_cfs_rq_runtime`. No actual runtime
throttle callback, configuration, task, queue, clock, kernel privilege or
scheduler operation is implemented. The original callback's test-supplied
return is explicitly passed in and its invocation represented only by a
numeric intent; its real behavior is outside scope.

Input 48 LE bytes: copied signed remaining bit pattern, unsigned elapsed
delta, explicit bandwidth-used, runtime-enabled, already throttled, and
test-only callback-result flags. Flags must be 0/1. Output 24 LE bytes:
new copied signed remaining bit pattern, callback intent, result.
Disabled paths leave remaining unchanged; active subtraction is unsigned
modulo with signed-positive comparison and existing-throttled precedence.
Shape/domain refusals preserve output.

Replay:
```sh
python3 tests/test_linux_sched_cfs_account_values_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/cfs-account --fair-original /path/fair --lag-original /path/lag
```

8,976 original C O0/O2/UBSan vs HIA and independent model, 6,736 disabled,
599 callback intents, 853 true result, eight domain and 70 shape refusals,
four compiled mutations and exact cold HIA object match. No real throttle
operation or production adoption.
