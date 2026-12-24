# Clean exact anonymous numeric shift-table replay

The manifest binds exactly 20 pinned remote files: the ordinary
numeric-only table source, original source lock, historical functional
test and receipt, helper imports, four complete upstream files and
the existing canonical external ctype source. It does not provide
or execute a matching function, registry, filtering operation or real
network/driver input.

Two separately retrieved remote file sets (20 exact file identity
checks each) were materialized and actually replayed in fresh separate
directories. Both reproduce the same historical receipt byte-for-byte,
including the 5,094 old supplied-pattern rows / 1,376,856 numeric table
entries, unchanged native object identities, original true C
ELF32/ELF64 profiles and ordinary no-write/link control evidence.
The two new aggregate receipts are also identical. Changed external
provider bytes are refused before compiling. These replay counts are
not new independent source replacements.

```
python3 tools/materialize_native_linux_sched_supplied_optin_bundle_v1.py \
 --manifest compatibility/native-linux-sched-supplied-bm-shift-tables-optin-v1.json \
 --from-bundle INPUT --out NEW_BUNDLE
python3 tools/replay_native_linux_sched_supplied_bm_shift_tables_optin_v1.py \
 --compiler PINNED_COMPILER --qemu-i386 PINNED_QEMU \
 --bundle NEW_BUNDLE --build NEW_BUILD
```

Materializer uses only explicit file bundles or local Git stores.
The runner checks all source bytes before and after replay, and runs
the original table-only test; original matching, callback and
initialization/registry functions are never built or run. No actual
kernel or production route changes.
