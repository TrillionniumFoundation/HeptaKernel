# Native HIA calendar conversion and timespec predicates — 2026-12-23

This increment adds three HIA exports. Its final ordinary host campaigns return
**4,821 times**, followed by saved replay with zero new HIA compilation, decoder,
library load or subject execution. Full Linux acceptance remains **HOLD**.

| Export | Unique input vectors | Actual HIA calls |
| --- | ---: | ---: |
| `native_linux_mktime64_v1` | 429 | 429 |
| `native_linux_timespec64_equal_v1` | 1,460 | 2,920 |
| `native_linux_timespec64_is_epoch_v1` | 736 | 1,472 |

The predicates run at aligned and one-byte-unaligned root addresses. All 632,756
root/guard bytes match the independent models. Calendar has six scalar arguments
and no external buffer: `alignments=[0]` means one pass per case and the recorded
root-byte count is correctly zero.

## Exact behavior and compilation

The [calendar source](../../src/linux_calendar64_values_v1.hepta) implements the
pinned Linux `mktime64` expression. All six arguments contribute their low32
bits. Month adjustment, the parenthesized calendar sum, `367*month` and the
separate `year*365` product preserve the original unsigned32 operations. The
signed64 result is returned as time data, including -22 and -75. Extreme inputs
retain the C-expression meaning rather than an unrestricted Gregorian claim.

The [predicate source](../../src/linux_time64_predicates_v1.hepta) accepts every
raw signed64 field, including negative and noncanonical nanoseconds. Equality
compares both fields; epoch detection requires both zero. All view lengths must
equal 16 before any input load; malformed shapes return encoded EINVAL. The native
corpus uses separate readonly allocations. Source-only alias observations remain
separately attributed to source interpretation.

Each build freezes 80 project inputs and produces two byte-identical ordinary
Disjoint objects. Original Core admission, complete loader binding and the
unchanged standalone stack policy pass.

| Component | Object bytes | Object SHA-256 | Maximum standalone stack |
| --- | ---: | --- | ---: |
| Calendar | 6,856 | `bfc174e807e47f5d9bede66199349d6bc8aba16d83647eebf8527b9e8398e75e` | 13,456 / 65,536 |
| Predicates | 4,256 | `bf1d3b3d0c615ca672b22b108151613c64d459a8f840540e7d96cecd5d219572` | 10,480 / 65,536 |

Calendar passes 16 model tests, 10 actual-HIA source tests, 28 semantic witnesses and
eight scalar-observer controls. Independent static review finds no mismatch
within its recorded source, integer-bound and ABI scope. Predicates pass 9 model
tests, 11 source tests and 21 semantic witnesses. The final shared-control run
passes 13 loader, 17 observer and 25 replay tests and rechecks both builds without
execution before running those controls.

Independent compiled-C reference uses the unchanged pinned Linux function or
inline-helper bodies. It matches 429 calendar cases and 2,052 predicate cases;
144 borrowed-view shape errors are excluded because the C helpers have no
corresponding view adapter. Calendar C compilation uses undefined-behavior
instrumentation and records every argument conversion and signed32 month cast.
These **2,481 C calls** are separate from HIA calls and are not live clock syscalls.

## Retained originals

[manifest.json](manifest.json) records complete member sizes, modes and SHA-256;
[summary.json](summary.json) records final counts. The six top-level
build/host/replay reports are exact inspection copies with original paths.

- `raw-evidence.tar.xz` retains 662 regular files and 13,064,776 payload bytes:
  final Make/source/C/build/host/replay records, original source campaigns,
  mutation witnesses, reference runs, static review and integration records.
- `final-shared-controls.tar.xz` retains 14 files with the final controls,
  command streams, source snapshots and report.

Every member was compared with its original bytes and mode. Historical source
and reference repetitions are retained without adding them to native coverage.
Qualified compiler binaries remain those restored from the existing locked
ext2 enumeration capsule. Make runs the complete new source/reference/native
stages with retained command records; the Actions matrix includes both
components. Local PASS does not assert a hosted workflow conclusion.

## Reproduce

Use a fresh absolute workspace outside the checkout:

```sh
make -f tools/linux_time64_native.mk restore-linux-time64-native-tools \
  TIME64_NATIVE_WORK=/absolute/fresh-time-work
for component in calendar predicates; do
  make -f tools/linux_time64_native.mk "test-linux-time64-$component-source" \
    TIME64_NATIVE_WORK=/absolute/fresh-time-work
  for target in build-linux-time64-native run-linux-time64-native verify-linux-time64-native; do
    make -f tools/linux_time64_native.mk "$target" \
      TIME64_NATIVE_COMPONENT="$component" \
      TIME64_NATIVE_WORK=/absolute/fresh-time-work
  done
done
```

Clock hardware, live timekeeping, syscall entry/copyout, fault/SMP behavior,
guest execution, other architecture layouts and default-runtime integration
remain open. These objects do not close a whole-system gate or clock syscall.
