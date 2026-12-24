# Native Linux LP64 PELT divider and average value V1

The pinned Linux 7.3.4 original `get_pelt_divider` (pelt.h), `___update_load_avg` (pelt.c), LP64 `div_u64` and `div_u64_rem` (math64.h), `sched_avg` struct (include/linux/sched.h), and generated `LOAD_AVG_MAX` constant define this pure value candidate. All full upstream Git blobs were verified in the Dot run. Additional exact excerpts and previous fair/PELT source locks bind provenance. The original C uses a local sched_avg initialized from explicit inputs, with WRITE_ONCE shimmed as a scalar assignment; this is not scheduler concurrency or memory-ordering validation.

ABI `native_linux_sched_pelt_average_lp64_v1` takes exactly 40 LE bytes: u64 load multiplier, u64 load_sum, u64 runnable_sum, zero-extended u32 util_sum, u64 period_contrib (validated 0..1023, the original reachable period range). Produces exactly four LE u64 values: divider (=46718+period_contrib), wrapped product divided by divider (load average), runnable sum divided by divider, util sum divided by divider. Invalid shape, util_sum high bits, or unreachable period return -EINVAL without output writes (wrapper policy). The original load product wraps before division. The divider cannot be zero under the accepted input bounds. The exact previously tested unsigned division/read/write helper bodies are reused within the independently compiled module.

Replay:
```sh
python3 tests/test_linux_sched_pelt_average_lp64_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-pelt-average-replay
```
Optional `--pelt-original` (pelt.c, sched-pelt.h, math64.h, pelt.h) and `--fair-original` (fair.c, sched.h, include-sched.h) together verify all full-source hashes and the exact extracts. Original C GCC -O0/-O2, independent Python wrap/division, real native HIA compare all 1024 divider periods across boundary and seeded random values. Two cold objects byte-identical and five compiled mutations. Zero live scheduler calls. No actual PELT state evolution, scheduler runqueue, locking, hardware controls or deployment is claimed.
