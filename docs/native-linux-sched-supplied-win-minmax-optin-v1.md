# Standalone supplied window-extrema replay

The immutable manifest enumerates 25 exact paths: one HIA source, its
source lock, two retained upstream fixture files, two whole original
upstream files, six historical test programs, seven imported test
helper files and six exact receipts. A helper's inclusion is not a
claim that a separate HIA module or production path is built or called.
The original supplied extrema implementation is the only HIA object
under qualification. The finite-state proofs are derived mathematical
tests; upstream does not supply a recognized minmax KUnit suite at the
pinned tree. Nothing queries real clock, process, or scheduler state.

The existing offline materializer takes an explicit file bundle or user
provided local Git object store with the manifest's exact blob objects.
No network fetch is implicit. Run:

```
python3 tools/materialize_native_linux_sched_supplied_optin_bundle_v1.py \
  --manifest compatibility/native-linux-sched-supplied-win-minmax-optin-v1.json \
  --from-bundle INPUT --out NEW_BUNDLE
python3 tools/replay_native_linux_sched_supplied_win_minmax_optin_v1.py \
  --compiler PINNED_COMPILER --bundle NEW_BUNDLE --build NEW_BUILD
```

The runner verifies all blob/size/SHA identities before compiling,
refuses modified bytes, and only launches exact bundle-local ordinary
test files with environment user Python packages and PYTHONPATH disabled.
It checks the result receipts byte-for-byte against their deeply frozen
historical versions and verifies all input bytes again after execution.

Two separately retrieved remote source bundles (25 connector reads each)
were materialized into fresh directories and replayed. Each passed all
six historical entry points and all six receipt bytes match. Their final
aggregate receipts are identical. Both compile against the same pinned
ordinary native compiler and complete original Linux C/header; the
historical tests exercise their own two-cold builds, exact original user
mode C, derived models, guard/negative controls or finite proofs as
defined individually.

The aggregate 123,646 counts include overlap across the historical
comparison and serial proof domains, not new distinct vectors or multiple
new HIA implementation replacements. Replay closes this isolated
reproducibility gap only. No original/default/production route is changed.
