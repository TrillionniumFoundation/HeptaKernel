# Native anonymous-page publication binds the live paging mode

The anonymous-page publisher previously checked IF, the exact active CR3,
EFER.LMA/NXE, its six page addresses, the expected parent chain, and every
current/candidate leaf. It did not bind those reads to four-level paging or
require supervisor write protection. This left a real admission gap: the exact
historical native object publishes successfully with CR0.WP clear, with
CR4.PCIDE set and PCID zero, and in an actual five-level paging guest.

The five-level experiment installs a valid additional identity level. The
old publisher interprets the supplied PDPT as a page directory and commits
its child pointer at that wrong level. The experiment establishes that an
unsupported topology was admitted; it is not evidence of a completed privilege
escalation. The PCID-zero experiment establishes acceptance outside the
qualified non-PCID profile, rather than a measured stale-PCID exploit.

## Native checks and unchanged modes

`src/x86_guest_anon_publish.hepta` now calls its native `paging_mode` helper
after the existing IF check and before geometry, table access or publication.
The helper reads the real CR0, CR4 and EFER and requires:

| Register | Required state |
| --- | --- |
| CR0 | PE, PG and WP set |
| CR4 | PAE set; LA57 and PCIDE clear |
| EFER | LME, LMA and NXE set |

An unsupported mode returns the existing invalid-configuration status 6.
No supplied page or parent entry is read or written by the publisher on that
path. IF=1 retains status 16. Existing stale-parent and invalid-table statuses
remain unchanged. PGE, SMEP and SMAP are not rejected: these table operations
use supervisor mappings and the admitted user leaves do not carry G. Tests
execute successful publication with PGE alone and with PGE/SMEP/SMAP together.

`tools/author_pf_demand_zero.py` retains the complete publisher, including the
helper, with its declared function-name mapping. The generated HIA callback
also calls that same helper before dereferencing its GS descriptor. This
early check matters because waiting until the final publisher call would
allow the callback to zero a reserved frame, stage a table, and write records
before refusing the incompatible CPU mode. The new actual-CPL3 fault case
checks that all of those buffers remain unchanged with WP clear.

## Executed evidence

The focused campaign runs both the repaired object and a byte-identical
reconstruction of the historical source on PC and Q35. The historical source
SHA-256 is
`dc4dda35e84d420600077ffec1091e47844e305be16b7a464bef3eda02f15e19`.
Removing exactly the added mode block and helper must reproduce that hash;
this prevents an invented baseline from replacing the actual prior code.
Both objects are compiled twice with an empty PATH using the unchanged
locked kernel compiler. Complete native text is checked after symbol
renaming, final linking, and ELF32 Multiboot container conversion.

The 28 VM executions cover seven CPU configurations, two native objects and
two boards. Six historical executions reproduce the newly rejected admission
gap. The repaired source refuses all six and preserves both complete leaf
tables, the complete publication directory and its live parent. Both sources
also preserve their existing NX-disabled refusal. Every run records CR0,
CR3, CR4, EFER and 57,344 bytes of before/after table data. Only hardware A/D
bits in active upper/identity tables are excluded from equality; every byte of
the leaf tables and publication directory is compared exactly.

The existing PFE02 callback campaign passes its 30 original normal/refusal
executions with the regenerated callback. Two additional PC/Q35 runs execute
a real user page fault with WP clear and confirm zero callback records,
unchanged selected storage, unchanged reserved physical pages and unchanged
leaf tables. The two pre-existing reserved-PTE emulator discrepancies remain
retained as architectural failures with zero qualification credit. Compiler
mutation controls were not rerun in this focused regression.

Evidence is retained in
`validation/native-anon-paging-mode-20261209/`. The execution archive contains
the native objects, boot images, raw table streams, complete page-fault
observations, reports and original source snapshots needed to inspect these
claims.

## Reproduction

```sh
make -f Makefile -f tools/anon_paging_mode.mk test-x86-anon-paging-mode \
  PYTHON=python3 \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/kernel-compiler \
  QEMU=/absolute/qemu-launcher \
  QEMU_BINARY=/absolute/qemu-system-x86_64
```

The target first checks exact callback regeneration. The underlying Python
campaign accepts `--output` for a caller-selected new evidence directory.
The normal page-fault campaign includes the new
`paging-write-protection-off` case and still uses its existing compiler locks.

This closes a live-mode admission gap in the bounded anonymous-memory owner.
It does not establish arbitrary page-table ownership, SMP shootdown, NMI
exclusion, faultable kernel copying, general VMA management, PCID support,
five-level support or whole Linux compatibility. The complete-kernel
acceptance state remains HOLD.
