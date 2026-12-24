# Clean exact-source ordinary supplied integer fold replay

The 26-path exact manifest includes the three numerical fold/remainder
source alternatives, the already-qualified canonical external
PR #442 remainder file, exact locks and functional receipts, test
helper imports, and two complete pinned upstream files. No original
codec or kernel state is used. The external remainder source is
not duplicated as a new implementation in this branch.

Two independently retrieved sets of 26 remote file checks were
materialized to fresh directories; each ran the exact three
historical functional test programs with the pinned ordinary native
compiler and true original C QEMU i386 profile. All three historical
receipts match byte-for-byte in both runs. The aggregate receipts
match as well. The 462,231 counted comparison rows include the
same historical 154,077 numeric inputs for the three versions; they
are not additional distinct source functions or vectors. A deliberately
changed provider blob is refused before compilation.

Use the existing offline materializer with explicit exact source files
or local Git object stores; no implicit network fetch occurs:
```
python3 tools/materialize_native_linux_sched_supplied_optin_bundle_v1.py \
 --manifest compatibility/native-linux-sched-supplied-modnn-optin-v1.json \
 --from-bundle INPUT --out NEW_BUNDLE
python3 tools/replay_native_linux_sched_supplied_modnn_optin_v1.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --bundle NEW_BUNDLE --build NEW_BUILD
```

The mixed historical timing measurements are not replayed as
deterministic functional results. The original scalar implementations
remain alternatives with no production/default route switch.
No actual codec, ECC/transport operation, physical device, or kernel
state is accessed. Physical i386 HIA remains outside the qualification.
