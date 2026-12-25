# Three ordinary numeric cost images: static machine shape

The exact previously measured old/new native and C O2 images are pinned by SHA-256. This analysis only counts static machine instructions in their executable text. Native counts include the complete body and wrapper; C counts only the corresponding original exported functions, which have no internal calls. No native image is executed here; no code generator or decoder changes are made.

| Family | Old HIA instructions | Candidate HIA instructions | Original C selected instructions | Candidate non-LEA frame operand instructions |
|---|---:|---:|---:|---:|
| Sign extension, 2 exports | 298 | 266 | 12 | 146 |
| Word parts, 6 exports | 202 | 192 | 15 | 74 |
| Byte swap, 5 exports | 401 | 369 | 16 | 179 |

The reduced arithmetic variants retain one static wrapper-to-body call per export and large frame operand counts. The corresponding original C entry points have no frame operands or calls. This substantiates a common remaining code-shape gap, not a measured dynamic count or per-cycle explanation. In particular the C sign-extension prototype omits the native status/mode and invalid-index checks; the earlier cost test compared defined values only, so these function shapes are not fully interchangeable. See the unchanged full original semantic reports and cost comparisons in `e2f8fb36`, `fc097f0e`, and `513d4498`. No adoption or kernel-level closure claim.
