# Standalone exact-source public ordinary numeric test replay

The manifest binds 31 exact historical files from pinned Linux,
PR #434, PR #440 and this branch. It includes two existing external
HIA providers, their exact source locks and earlier receipts, the
whole original relevant public sources and numeric helpers, three
new historical test programs/receipts and their shared imported test
helper files. The third test builds a disposable explicitly typed
numeric HIA comparison probe, not a C type-macro provider.

Two independently retrieved source sets (31 exact connector reads
each) were materialized and replayed. All three historical receipts
are byte-identical in both fresh directories; the aggregate receipts
are also identical. An altered source is refused before compilation.
The original C executes on actual host LP64 and true ELF32 under
QEMU while native HIA executes in its existing x86-64 profile. 

Separate evidence counts are preserved:
* public integer-only hash subcase, independent supplied integer corpus:
  55,969 scalar/profile comparisons;
* complete ordinary shift public vectors: 90 comparisons;
* numeric-only static type subcase: 12 original C classifications and
  131,328 separate explicit HIA comparison probe rows.

These heterogeneous counts are not summed into a new source count.
Pointer/string/hash-table tests, actual kernel KUnit runner, physical
i386 HIA, C enum inference implementation and real toolchain
replacement are not qualified here. Existing ordinary external source
is referenced, not copied into this branch as new implementation.

```
python3 tools/materialize_native_linux_sched_supplied_optin_bundle_v1.py \
 --manifest compatibility/native-linux-supplied-public-numeric-tests-optin-v1.json \
 --from-bundle INPUT --out NEW_BUNDLE
python3 tools/replay_native_linux_supplied_public_numeric_tests_optin_v1.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --bundle NEW_BUNDLE --build NEW_BUILD
```

Neither command performs any real kernel state or production change.
