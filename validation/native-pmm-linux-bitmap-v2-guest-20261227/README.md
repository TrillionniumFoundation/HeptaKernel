# Native Linux bitmap PMM v2 guest evidence, r4

The retained r4 build and actual QEMU execution qualify a single-core isolated
arena. The default allocator is unchanged and full Linux acceptance is **HOLD**.
See `docs/native-pmm-linux-bitmap-v2-guest-20261227.md` for scope and reproduction.

## Observed result

| Evidence | Result |
| --- | ---: |
| Guest images | 9 |
| PC/32 MiB and Q35/64 MiB boots | 18 |
| Positive allocator calls | 460 |
| Positive physical page writes / verifications | 506 / 506 |
| Positive page reuses | 254 |
| Expected semantic failure boots | 14 |
| Independent evidence refusal controls | 37 |
| New guest boots / subject compiles / calls during saved replay | 0 / 0 / 0 |

The correct native catalog makes 227 calls per machine; invalid-state refusal
makes three more per machine. Page counts exclude deliberately failing boots.
All streams are complete, and every guest stderr is empty. Stage 91 is required
for physical-content controls; exceptions and geometry/live failures do not pass.

## Files

- `build-report.json`: exact original r4 report, including 34 source identities,
  451 required artifacts, five admitted native builds, nine images and 57 retained
  external build commands. Its historical status is `BUILT` and its guest count
  is zero; execution is recorded separately.
- `execution-report.json`: original desktop report for the eighteen actual
  guest boots, including commands, image/QEMU identities and binary observations.
- `independent-replay-controls.json`, `independent-replay-process.json`, and
  `independent-replay.stdout` / `.stderr`: local independent replay, 37 refusal
  controls, exact invocation, interpreter/runner identities and process result.
- `runtime-tool-receipts.json` and `launch.json`: original remote launch,
  upload, status and read receipts, plus the actual payload invocation.
- `transfer-verification.json`: verifies all 60 members of the original desktop
  transfer against the received execution/launcher bytes and runtime receipts.
- `source-dependencies.json`: exact build inputs, additional compiler qualifier
  lock/source dependencies, and the standalone packaging interfaces.
- `raw-evidence.tar.xz`: complete raw files, including the original
  `execution-evidence.tar.gz`, all guest streams, all build outputs, qualified
  compiler binaries/reports/candidate sources, additional qualifier dependencies,
  replay receipts, and the packaging script.
- `archive-manifest.json` and `archive-verification.json`: exact member paths,
  sizes, modes and SHA-256 values, plus verification of every archived byte.

The raw archive has 621 regular members containing
31496747 uncompressed bytes and is
3847028 bytes compressed. No remote QEMU executable is
included; its identity and version are retained in the execution report.

## Identity

| File | SHA-256 |
| --- | --- |
| `raw-evidence.tar.xz` | `9d55825e68efa4624db57c8c7d8d21965d05221e210caa7e3503dd0086bcb4df` |
| `build-report.json` | `27507694d428ff921c46046e604057d16da9c2731ddc0d67b7a4f0c4dfa000bc` |
| `execution-report.json` | `c7ed5db354561992fb5189ef92d8278ff263273eb1834f721fa37e04e87db36f` |
| `independent-replay-controls.json` | `9b1184eeca13e36e0087c00787cfaa065115251b720e41abf090127e190c007e` |
| Original desktop transfer, retained inside raw archive | `8e191651319691afa9517e8850dc7e045bb596136ddc745ead5fab3cf9688ac6` |

Archive member names are relative under `original/`; reports preserve original
absolute execution/build paths. Inspect into a separate directory. Exact saved
replay needs those paths in an isolated environment; use the fresh-run Makefile
for portable reproduction. Packaging rereads every member's bytes, size and mode
and compares it with the original file before publication. It adds no guest boot,
allocator compile, or allocator call. Prior attempts remain separate.
