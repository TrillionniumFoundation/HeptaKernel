# Native VFS read/write dispatch preflight (experimental HOLD)

Separate HIA implementation of the bounded decision prefix of Linux 7.3.4
vfs_read/vfs_write, pinned commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d,
fs/read_write.c blob ccaaa454dce0240a38c1cb0fa88896dd347b541f.
Full source SHA-256 3b0f4859b379dce907d3836354bbc1d1fd8af98b84189630125126021f343f23.

Eight little-endian u64 request words: direction (0 read,1 write), selected
mode bit present, selected CAN bit present, supplied access_ok result, count,
supplied rw_verify_area result (0 or negative errno -1..-4095), direct
operation present, iterator operation present. Mode bits are normalized
booleans, not raw Linux f_mode. The last three words do not grant authority.
Five u64 reply words: wire status, signed errno encoded in two's complement,
pending dispatch count, decision-stage mask, pending route (0 none,1 direct,
2 iterator). Status 1 is insufficient reply capacity (no writes); status 2
is malformed input (remaining words zero). Stages 1/2/4 mean the access
check, verify check, and write bracket respectively are logically reached;
they are not live effects or permission receipts. With no selected route
the dispatch count is zero. On successful planning, the count clamps at
MAX_RW_COUNT = 0x7ffff000, scoped to 4 KiB x86-64 pages. A zero errno with
route 1 or 2 is only a dispatch plan, not a completed read/write.

The independent C oracle extracts both complete original Linux functions
after verifying the pinned file SHA-256 and Git blob SHA-1. Observing shims
require access_ok then rw_verify_area on the original unclamped count,
direct operation preference, write start before callback and write end after
the counter increment (including missing-operation error). Callbacks return
zero intentionally; positive transfer accounting, actual user-pointer
validation, security hooks, actual file operations and actual write brackets
are not implemented. Synthetic supplied verify errors are bounded; the
oracle covers ordering even with synthetic combinations not realizable by a
live Linux file. This candidate does not replace or integrate #282's numeric
rw_verify_area implementation, #271's write limits or the llseek candidate.

Two fresh local runs, identical reports: 12,560 comparisons, 19 exact
branch categories, 74 malformed requests, 40 short replies and eight
independently compiled semantic mutation controls (mode, capability, access,
verify, clamp, direct priority, missing operation, write bracket).
Both empty-PATH builds and loaded .text identities match, with guard bytes
and unused buffer preserved, no undefined native symbols. First test run
rejected its mistaken expected category count 16 (actual 19; exact category
set now derived, no comparison removed); second rejected a mutant with
unreachable CFG, preserved locally and replaced with a predicate mutation.
The original native subject is unchanged across the two final runs.

Source/object/text SHA-256:
089fb26cde7196d373515ceb41cf8ed609e1fd7ba9f77cfcd88d4372775c832d /
42cdebe1ecfb4158086e1f8cdc8a1f907950d89d810e9c6ab67b3f9b8f44fb91 /
d0e7759a0cfce6566fe4be535f531e102c864374adc9c96b0faf763d4b6465ca.

Compiler experimental Hepta #965, exact 5a1658e9ac1d8318eff4f0703c40f1ea13350685.
Independent CI is required. Full Linux remains HOLD, no syscall or gate credit.
All 17 HOLD gates, 422 syscall obligations, original historical failures,
post-IRET stale requirement, 3s/5s/60s budgets and both production locks remain.
