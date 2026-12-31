# Actual restored runtime105 default adoption

This directory preserves the completed four-stage adoption operation and its exact candidate inputs. The operation ran once on ai395 in the restored runtime105 container. All four real processes returned zero: current entry, default preparation, bare Make with no target argument, and independent default-entry readback.

Read [the integration guide](../../docs/runtime105-restored-default-adoption-v1.md) for the route, exact environment, retained images, reproduction conditions, and remaining integration boundaries.

## Complete archive

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `adoption-v2.tar.xz` | 270,948 | `4b3b41edf4d6c0f7f07ed5fe716b25375363a70478aba1ab4d1127781aa5a13e` |
| `adoption-v2.tar.xz.index.json` | 33,331 | `d58e5b5d5292a66cf85a16247e405a31f36cea2a235f481a6187b03b0fb8584d` |
| `seal-report.json` | 1,372 | `2d90037e3d460cf8d902c9f1ce52f4d48bd313696deb9c4e065d88a6b9152966` |
| `seal-inputs.json` | 4,334 | `3dec3b0287f0fb5f0b898bf1d67c5f9b50edb1c1be16f979f22429e38d4f706e` |

The executed archive readback checked 152 members, including 124 regular files and 5,058,006 payload bytes, with their identities and modes. The archive includes the complete 1,700,362-byte preparation report, exact Makefile before and after, all original process outputs, and the adoption driver.

The original restored runtime105 execution archive is retained separately in [runtime105-restored-guest-complete-20261231-a10c](../runtime105-restored-guest-complete-20261231-a10c/). This smaller archive adds the adoption evidence without duplicating that complete archive or its restored build tree.

## Standalone original reports

- `operation-report.json`: complete process argv, environment, durations, output identities, before/after Makefile identities and final status.
- `current-entry-report.json`: current checkout entry before the local default change.
- `bare-default-entry-report.json`: the entry produced by the actual no-target Make invocation.
- `bare-default-verification-report.json`: independent verification of that entry.
- `actual-operation-h-terminal.json`: durable terminal process status.
- `default-controls-v3.json`: four accepted and 107 rejected synthetic-metadata or actual temporary-file controls.

All original JSON files retain their original bytes. Wide integer and timestamp tokens are not normalized through a JavaScript JSON round trip.

## Execution accounting

The adoption consumed the previously completed 24-boot, 696-syscall/696-return matrix and its independent saved aggregation. It ran zero new guests, zero HIA compilers, and zero new clock admissions. No host kernel was installed.

The immutable operation report records `runner_local_default_adopted: true` and `main_default_changed: false`: those were the facts when the isolated operation completed. The later Git publication supplies the separate main-branch transition. The historical original build and qualification reports are not edited to imply that they changed the branch.

The global full-Linux acceptance state remains `HOLD`.
