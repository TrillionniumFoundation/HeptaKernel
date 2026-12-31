# Restored runtime105 default adoption

The repository default selects `production-kernel-v3`, the HIA runtime105 production entry. The change uses the exact Makefile produced and exercised by the restored-build adoption operation. It adds the v3 include and changes the single `all` prerequisite; the existing production entry and its image, source, and provider checks remain in place.

The qualifying operation completed all four stages: current entry verification, restored default preparation, an actual invocation of `/usr/bin/make` with no target argument, and independent verification of that invocation's entry report. Each process returned zero, without a timeout or stderr output. The operation is recorded as `RUNNER_LOCAL_BARE_DEFAULT_ADOPTION_PASS`.

## What the default executes

The root routing is:

```make
.DEFAULT_GOAL := all
all: production-kernel-v3
```

The root Makefile includes `tools/hia_production_boot_v3.mk`. That file invokes `tools/ensure_hia_production_boot_v3.py`, which supports the existing fresh-build and explicit adopted-build modes.

A bare `make` without an adopted build report selects the fresh production chain. The actual default-adoption test used a retained runtime105 composition report supplied through the environment. It supplied no Make target or command-line variable assignment. The completed test establishes default routing and full entry verification in adopted-build mode; its execution counts must not be relabeled as a new fresh compilation.

The recorded environment was:

| Variable | Value in the qualifying container |
| --- | --- |
| `HIA_PRODUCTION_V3_ADOPT_BUILD_REPORT` | `/__w/_temp/production-kernel-entry-v3-52919358826-1/entry/runtime105/report.json` |
| `HIA_PRODUCTION_V3_OUTPUT` | `/adoption/bare-default-entry` |
| `HIA_PRODUCTION_V3_PYTHON` | `/usr/bin/python3` |
| `HIA_PRODUCTION_V3_TOOLCHAIN_REPORT` | Empty |

The test explicitly removed `MAKEFLAGS`, `MFLAGS`, `GNUMAKEFLAGS`, and `MAKEFILES` from the command environment. Its Make argv was exactly `["/usr/bin/make"]`. The complete process argv, environment, resource records, and output identities are preserved in the [operation report](../validation/runtime105-restored-default-adoption-v1/operation-report.json).

## Qualification consumed by the transition

The selected composition contains 105 native HIA objects. The prior restored execution completed 24 guest boots, 696 syscall observations, and 696 syscall returns. A separate aggregate invocation replayed every captured case without starting another guest. Both reports bind the selected image and the complete production matrix.

| Suite | Guest boots | Syscall observations / returns |
| --- | ---: | ---: |
| Runtime | 12 | 308 / 308 |
| Anonymous memory | 4 | 132 / 132 |
| Memory protection | 4 | 140 / 140 |
| User copy | 4 | 116 / 116 |
| Total | 24 | 696 / 696 |

There were 16 successful user-entry observations and 8 expected early-entry refusals. The [restored execution documentation](runtime105-failed-guest-resume-v1.md) describes the original failed attempt, subsequent recovery, and complete preserved execution archive.

The adoption operation itself performed **zero new guest executions, zero HIA compiler invocations, and zero new clock admissions**. It retained the original build and execution reports unchanged, verified their identities, and recorded the current entry separately. The original unsuccessful CI run remains an unsuccessful historical run.

The selected images are:

| Image | Bytes | SHA-256 |
| --- | ---: | --- |
| Linked ELF64 | 2,548,040 | `162c7c645bbb0776ae762b3329ea921bd4f19ef11c7ca70c6b2438c77f9f7474` |
| Guest ELF32 | 2,542,432 | `338bb6c136fd6f61d0d3f83ec67b7bac0a8267e1cfbf15a6a1f34dfc82a0e6d1` |

## Preparation and independent readback

`tools/prepare_hia_restored_runtime105_default_v1.py` takes the current adopted entry report, the complete execution and aggregate reports, the restoration receipt, the checkout, and a new output location. It checks the original runtime105, 104, 103, and 102 source closures, their image and report bindings, and the saved guest evidence before changing the local default.

The preparation records the before and after Makefile, the exact patch, the protected source identities, and the original report identities. The route must have a canonical inverse. A second transformation check rejects a conditional or otherwise ambiguous default route. Replacement and readback are recorded separately so a failed post-replacement read cannot be reported as an unchanged checkout.

The actual operation used:

```sh
/usr/bin/python3.13 -I -S -B tools/prepare_hia_restored_runtime105_default_v1.py \
  --entry-report /adoption/current-entry/report.json \
  --execution /work/evidence/execution/report.json \
  --aggregate /work/evidence/aggregate/report.json \
  --restoration-receipt /work/evidence/restoration/report.json \
  --checkout /__w/HeptaKernel/HeptaKernel \
  --output /adoption/preparation
```

These are the recorded container paths. Reproduction requires the retained source and evidence restored at their bound paths, with their original contents and permissions. Renaming report paths or editing recorded identities is not a restoration procedure.

After preparation, the driver ran the bare Make command and independently invoked:

```sh
/usr/bin/python3.13 -I -S -B tools/ensure_hia_production_boot_v3.py \
  --verify-only /adoption/bare-default-entry/report.json \
  --verification-output /adoption/bare-default-verification
```

The narrow preparation controls accepted four valid cases and rejected 107 invalid or failed-operation cases. They are preserved separately from the actual provider and default-entry runs; they contribute no guest or native HIA execution count.

## Exact artifacts

The tested root Makefile transition was:

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Before Makefile | 278,866 | `c3b2ebabca143165fafed11abe8c81e84b9edca0ab936396f151049d82997ffb` |
| After Makefile | 278,906 | `a07bd0e16c2d9847e8c0488619271d69e6b3470e37fea6072733eaf887671dda` |
| Preparation report | 1,700,362 | `defdc8a5973d3a75ebfea01e0d8e388135e49d3ffb6a900809ee6cfede22ebea` |
| Bare-default entry report | 9,543 | `f7849e76bc82e5cb0181b4b5dbb820fbad3c561da1e13c78433d2be11c054b7b` |
| Independent default verification | 2,488 | `e9f1568379769458217da916c55b974c900035e262de4f607d89fad8c0e2aeee` |
| Four-stage operation report | 15,204 | `386e654f77c0995ec62d15801cef818d91dafee8290246014f46bcfacf7689f3` |

The [adoption evidence directory](../validation/runtime105-restored-default-adoption-v1/) contains the complete sealed archive, its member index, the seal and process receipts, the exact input identities, the controls, and standalone entry and operation reports.

The archive `adoption-v2.tar.xz` is 270,948 bytes with SHA-256 `4b3b41edf4d6c0f7f07ed5fe716b25375363a70478aba1ab4d1127781aa5a13e`. Its index is 33,331 bytes with SHA-256 `d58e5b5d5292a66cf85a16247e405a31f36cea2a235f481a6187b03b0fb8584d`. The actual seal readback covered 152 members, including 124 regular files containing 5,058,006 payload bytes. The archive retains the preparation's full report and original process outputs; it does not duplicate the previously published complete runtime105 execution archive.

The immutable operation report records `main_default_changed: false` because that operation changed and verified its isolated checkout before publication. The subsequent Git commit publishes the tested Makefile and tools to main. The report is retained as written, rather than retroactively changing the meaning of its fields.

## Result and next integration boundary

This transition closes the repository-default routing gap for the qualified runtime105 image. It does not install a kernel on the host. Whole-Linux acceptance remains `HOLD`: the complete syscall and subsystem inventory, hardware and driver coverage, and remaining live-execution integration obligations continue independently. New exec preparation, frame ownership, and context-check components require their own composition and execution evidence before they can replace this selected image.
