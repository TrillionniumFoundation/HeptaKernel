# Static conflict inventory: fixed main a03e8985 and #434 d0a65aa1

No merge, rebase, default modification, actual kernel execution, or new
qualification was attempted. The three fixed public tree snapshots are
main a03e8985452f817d838140bf0c161ebb03fd3dfb, #434
d0a65aa18d51090285f2d8aec38ca451ed3b5b22 and verified common ancestor
bd466edffb9a69ee79167839eb53f5c7ea1ca6b5. Actual static tree differences
identify 1,023 main-changed and 1,064 branch-changed paths; the intersection
has ten paths, of which eight diverge and two have identical blobs.

The two identical original Linux files under
`tests/linux_reference/find_bit_locked/` are `include/linux/bitmap.h`
and `lib/find_bit.c`. Their exact source identities may be shared without
changing either original source pin. The other eight paths are Makefile,
the find-bit ABI/source lock/docs/source, cases/reference, and author tool.
The branch and main find-bit declarations are **different contracts**, not
alternate implementations of one ABI:

- Main has four explicit numeric-width names, four parameter codes and
  metadata effect mask 14. The source lock contains 24 whole sources and
  ten exact definition regions.
- Historical #434 has five distinct LP64 names, differing parameter codes
  and effect mask 10. Its source lock has three whole source files.
- Both reference Linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, but the
  source-lock schemas, HIA source bytes, symbol rosters, tests and
  metadata layouts differ. Neither side's whole-kernel acceptance is
  established. No export name overlaps.

The Makefile edits are statically disjoint-line hunks, which does not
establish semantic merger safety. The ordinary scalar pack and standalone
opt-in entries do not need an automatic overwrite of the main Makefile.
Keep main's exact canonical files intact and retain the existing #434
historic commit, original locks and proof receipts. If an isolated
historical-only comparison is later explicitly required, use a separately
named historical-LP64-readonly evidence namespace, not a shared canonical
ABI or a rewritten historical receipt. This document proposes a preservation
boundary only. No rename or source relocation has been performed.

The JSON inventory records every conflicting path and exact blob, declared
ABI identities, distinct related named paths and static hunk ranges.
Actual convergence, privilege/ownership gates and production acceptance
remain out of scope and unverified.
