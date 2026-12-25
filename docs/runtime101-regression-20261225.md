# Fresh runtime101 build and guest regression — 2026-12-25

The unchanged default runtime was built from exact source
`832fb7d4a27029f30f4ddcec1d2b8f6f3462ca27` in an isolated checkout on ai395.
The fresh 101-object native graph passes its original binding and stack checks.
Its `guest32.elf` is 2,514,896 bytes with SHA-256
`1df60c9e7f38b8da53ee6a2c58f74d10a603a23f62285adad1df42d042186b2a`.
It retains 25 direct assembly call sites.

The same image completed all four selected original guest campaigns:

| Original campaign | Fresh boots | Actual syscalls | Completed returns |
| --- | ---: | ---: | ---: |
| Writable runtime | 12 | 308 | 308 |
| Readonly runtime | 12 | 308 | 308 |
| Process exit | 6 | 150 | 144 |
| Timer/IRQ | 4 | 308 | 308 |
| **Total** | **34** | **1,074** | **1,068** |

The six process-exit cases account for the six calls that do not return.
The timer campaign records 772 CPL3 IRQs and 33 additional idle IRQs. Every
group completes its final source, tool, image and artifact identity checks.

A separate saved readback re-reads all 34 original cases and runs the original
observers over the retained dumps, including timer corruption controls. It
passes with zero new guest boots. Initial sparse-checkout, launcher and saved
JSON representation failures remain recorded in the qualification summary;
their failed stages receive no successful-execution credit.

The five files in
[`validation/runtime101-regression-20261225/`](../validation/runtime101-regression-20261225/)
are byte-identical copies of the remote summary, process-stage reports,
saved-readback report and executed readback script. Complete build outputs and
original guest artifacts remain on ai395 at the paths recorded in those files.
This compact collection identifies the original evidence; it is not a portable
copy of the complete remote artifact tree.

This result belongs to the exact runtime101 source and image above. It does
not grant guest credit to the new 103-object device/string candidate, replace
the complete current-image 83-target matrix, or close a whole-Linux acceptance
gate. The candidate has its own build, binding and guest qualification.

The historical promotion audit lists 82 targets. The current workflow has 83,
including `test-disk-init-large-directories`. The 34 boots above belong to four
named guest campaigns; they are not 34 entries in that target inventory.
