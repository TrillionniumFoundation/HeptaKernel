# Remaining actual target syscall constants and original generated headers

Thirteen further genuine compiler profiles consume only restored immutable
original UAPI export bytes. Both actual macro preprocessing and compiler
read-only ELF section data reproduce independently cold. Original Kbuild
generator commands replay exact original generated input header bytes;
actual compiler dependency files select active headers. All selected source
table rows are numerically bound.

| target | actual numeric constants | active original table rows |
|---|---:|---:|
| alpha | 505 | 500 |
| sparc64 | 405 | 405 |
| m68k | 444 | 444 |
| parisc32 | 408 | 408 |
| sh | 437 | 437 |
| ARCv2 | 352 | 352 |
| parisc64 | 387 | 387 |
| openrisc | 348 | 348 |
| nios2 | 348 | 348 |
| microblaze | 465 | 465 |
| csky CK807 | 348 | 348 |
| um native x86 | 387 | 386 |
| hexagon explicit v60 | 347 | 347 |

5,181 actual constants; 5,175 active original table rows, of which
5,173 direct macro names and two exact explicit original visible renames.
The original CSKY and Hexagon generated table names sync_file_range=84
are explicitly undefined and replaced by sync_file_range2=84 in the
physically verified original active wrapper. Their first strict no-rename
refusals are retained. The actual old-name target compiles fail and produce
no objects. Removing the explicit undef or a differing numeric replacement
cannot pass. This is exact visible numbering, not an implementation or
argument-order equivalence assertion.

18 original generated headers reproduce exact bytes, 13 active. Six further
actual named constants independently bind included installed definitions.
Hexagon v60 is explicit only, never original v2 qualification. Xtensa exact
core target HOLD unchanged; no wrong core target consumer is executed.
No target code was run and no syscall behavior/kernel/HIA claim is made.

Replay: python3 validation/linux-uapi-syscall-constants-generated-cross3-20261224/replay.py.
