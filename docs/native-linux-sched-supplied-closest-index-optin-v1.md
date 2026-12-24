# Clean standalone supplied closest-index profile replay

The manifest binds exactly 25 paths from pinned remote commits: four
HIA candidates/superseded identity dependencies, original source and
version locks, the historical functional test programs and receipts,
helper imports and both complete pinned original Linux files.
No additional checked-out kernel or source tree is required. No test
is promoted into the actual kernel or production/default route.

Use an explicit local file bundle or local Git object store with the
existing exact-blob materializer (no implicit network):

```
python3 tools/materialize_native_linux_sched_supplied_optin_bundle_v1.py \
 --manifest compatibility/native-linux-sched-supplied-closest-index-optin-v1.json \
 --from-bundle INPUT --out NEW_BUNDLE
python3 tools/replay_native_linux_sched_supplied_closest_index_optin_v1.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --bundle NEW_BUNDLE --build NEW_BUILD
```

Run V2, V3 and V4 historical functional tests from the verified bundle
with environment Python imports disabled, fresh build locations and
actual ordinary original C / QEMU i386 processes. The prior standalone
V1 implementation is rebuilt as the exact identity dependency of V2;
its separate complete V1 historical suite is not rerun unnecessarily.
All input bytes are checked before and after replay, and a deliberately
changed HIA blob is refused.

Two independently retrieved sets, 25 connector file checks each,
were materialized and actually replayed. Each of three exact historical
functional receipts is reproduced byte-for-byte in both builds.
The new aggregate receipt is identical between them, including 23,823
comparison rows and 23,728 actual original ELF32-defined rows counted
with overlap of those historical suites. Timing benchmarks are
deliberately not rerun as deterministic functional receipts. No
new source implementation, physical i386 HIA, full kernel execution
or native kernel replacement is established by this reproducibility
closure.
