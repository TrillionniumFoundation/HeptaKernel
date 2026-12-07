# Qualified pinned Linux open-order execution

This is actual independent upstream Linux 7.3.4 reference evidence at fixed
commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It closes the missing runtime
reference for the three older-host ordering differences recorded by the
existing HIA O_TRUNC campaign. It does not turn those old differences into
matches, introduce Linux C into HeptaKernel, or close the whole openat/Linux gate.

Both the original reconstructed-source run and a fresh main Make run execute
PC and Q35, each guest performing seven full-table probes, four free-slot
error probes and one successful truncation. All four processes actually exit
33. These two campaigns repeat the same scope. The source checks bind the
96,081-file upstream tree and verify all 22,010 materialized files before and
after execution; no unexpected/modified materialized file was admitted.

`summary.json` records the result and exact artifact identities. `originals.tar.xz`
contains the full kernel build/configuration logs, actual bzImage, static init
ELF, initramfs, raw guest stdout/stderr, all command receipts and both source-bound
reports. It also preserves the exact probe, checker and Make inputs. The two
compressed reports and original-file manifest can be inspected separately.
The earlier WIP notes describe observations whose original files were lost;
none of those executions is added to the qualified counts here.

See `docs/pinned-linux-open-order.md` for the contracts, commands and compiler/
QEMU identities. The actual guest kernel reports 7.3.4. Every failed open
preserves the 16-byte sentinel and cursor 2; the final successful O_TRUNC
returns fd 71, empties the file, keeps the old cursor at 2 and starts its new
cursor at zero. Full project acceptance remains HOLD.

`independent-review.json` records a separate read-only source review with zero
additional executions. It distinguishes the existing 16-byte payload/cursor
observation from a file-length check and the checker's image consumption from
the source build whose complete original commands/logs are retained.
