# Native RF-preserving CPL0 IRQ qualification — 2026-12-05

**PASS for the explicitly bounded contract. Full Linux acceptance: HOLD.**

The compiler, source lock, raw-entry subject and standalone contract fixtures
are bound by `checkpoint.json`. The existing Core, kernel and user-frame locks
are not replaced.

The retained original campaign comprises 344 PC/Q35 contract runs and 16
independently compiled incorrect-compiler detections. Its 344 runs comprise 18
positive returns, 324 exact guard refusals and two missing-RF breakpoint
controls. All fifteen original integer registers are captured natively;
independent exception captures are checked against actual CPU trace records.

The 46 malformed source forms are rejected by the new native compiler. The
previous locked kernel compiler rejects the new profile. Eight original
kernel-profile subject ELF objects remain byte-identical under both compilers.
Three native generations and two empty-PATH rebuilds qualify the compiler;
`release-static.json` subsequently validates the exact published lock against
those already generated outputs.

## Retained files

| Artifact | Contents |
| --- | --- |
| `compiler-report.json.gz` | Original complete upstream/native qualification report plus the independent new-terminal oracle and refusal results |
| `bootstrap-report.json` | Original candidate bootstrap receipt; its `qualification-only` status is preserved |
| `release-static.json` | Actual post-generation lock validation, unique-key YAML, shell syntax and trigger-input coverage checks |
| `contract-report.json.gz` | Original 344-run report, image/text identities, frame receipts and CPU event comparisons |
| `source-controls-report.json.gz` | Original eight compiler-source controls and sixteen exact CPU detections |
| `compiler-originals.tar.gz` | All 2,755 retained compiler-generation/qualification files |
| `contract-originals.tar.gz` | All 2,240 original native subject, guest image, process, frame and CPU trace files |
| `source-controls-originals.tar.gz` | All 201 original controlled compiler and CPU observation files |
| `original-file-manifest.json.gz` | SHA256 and byte length for every one of the 5,196 archived files |

Archive headers are normalized for deterministic packaging. Their contents are
the original generated and observed bytes. No guest result was reconstructed
from a requested outcome. The reports themselves are retained unedited.

## Scope

These fixtures intentionally provide synthetic five-word initial hardware
frames. They do not claim external device IRQ delivery. Real external delivery
belongs to its separate integration campaign.

Thirty-four of the thirty-seven native guard sites are individually exercised.
Initial null/noncanonical/overrun capture stack safety is not proved: the entry
must push the original GPRs before it can inspect the resulting frame. A live,
mapped, exclusive lower-half capture stack remains a precondition. Post-dispatch
frame-pointer refusals occur before accessing the returned frame.

The real execution-breakpoint witness distinguishes RF-preserving return from
cleared RF. Incorrect compilers are produced from explicit Core-source changes
using the unmodified qualified compiler. There is no binary patching. A timeout
or an unrelated failure is never accepted as a control detection.

Hosted CI has not yet executed this checkpoint. The workflow pins the tested
QEMU/firmware package versions and QEMU executable SHA256; its container tag
and other packages are still mutable. General authority, nested fault/NMI,
FPU/SIMD, CPL3 capture, arbitrary SMP and Linux-wide semantics remain open.
