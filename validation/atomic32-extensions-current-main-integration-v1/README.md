# Atomic32 current-main integration review

This review integrates the complete previously executed derived and conditional
atomic32 qualification. All twenty existing current-main source members and
four recovered source files match the retained r2 source closure exactly.
No existing HIA source or frozen ABI was changed.

`review.json` records the exact commands, current-source bindings and zero new
native execution counts. The two fresh r2 replay reports retain the original
execution paths and independently check the native observations.
`current-source-and-archive.json` binds all 24 current sources and records a
complete fresh streaming check of the eight-part original capsule.
`optimization-controls.json` records both assertion-disabled refusals before
output creation.

The original complete 32,213,624-byte archive remains under
`validation/native-linux-atomic32-extensions-v1-20270101/`; it retains all
24,003 original files, r1/r2 native observations, controls and replay results.
The integration counts no historical call as newly executed. Hosted CI is
configured separately; publication alone is not a hosted PASS.

Recheck current bytes and all archive contents from a checkout:

```sh
python3 -I -S -B tools/check_atomic32_extensions_current_source_v1.py --verify-archive
```

Default-runtime integration, guest use and whole-Linux acceptance remain
separate; this review keeps full Linux acceptance at HOLD.
