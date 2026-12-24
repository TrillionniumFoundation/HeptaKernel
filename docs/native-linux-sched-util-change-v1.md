# Native Linux copied utilization-change flag V1

The exact Linux 7.3.4 `kernel/sched/pelt.h:cfs_se_util_change` function is pinned and compared to original C on a copied sched_avg. It clears the UTIL_AVG_UNCHANGED bit (bit31) only if the explicitly supplied UTIL_EST feature is enabled. This reproduces the result value; it does not reproduce or claim a real kernel WRITE_ONCE, memory-order effect or scheduler feature setting.

ABI `native_linux_sched_util_change_values_v1` takes 16 LE bytes (feature 0/1, prior u32 util_est encoded as zero-extended u64) and writes exactly 8 LE bytes (updated zero-extended u32 util_est). Invalid shape/feature or high bits refuse -EINVAL without writes. Input is unchanged. Original full pelt.h blob and original header macro provenance are independently verified through the source locks.

Replay `python3 tests/test_linux_sched_util_change_values_v1_native.py --compiler /path/to/qualified/disjoint/compiler --build /tmp/sched-util-change-replay`, optionally with matching --fair-original and --pelt-original directories. 16,392 real original C O0/O2/native HIA and independent model cases, including flag and full u32 width boundaries. 12 invalid domain and 70 shape refusals preserve canaries; two compiled mutations and byte-identical cold objects. No live scheduler calls or production changes.
