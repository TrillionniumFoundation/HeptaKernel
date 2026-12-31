# VFS poll with zero timeout — source candidate

This supplies syscall 7 in the existing resident-page VFS dispatcher. It is an
immediate regular-file readiness snapshot. Waiting, clocks, signal handling,
timers, queues and scheduling remain outside its contract. No candidate has
been executed.

## Production placement

The exact two-file patch adds an internal route and complete function bodies
to src/x86_linux_vfs_dispatch.hepta, and updates only supported_syscalls plus
five bounded-poll report fields in tools/build_hia_linux_vfs_dispatch.py.
The dispatcher retains its profile, fifteen imports and single export.
The existing builder still compiles one unified-router object. Its fixed
23-object / 53-record / 36-relocation gate and all compiler/source checks stay
unchanged. The default image still requires 104 objects.

The independent six-word leaf is for isolated qualification; do not add it as
a 105th production object. Actual compilation, stack proof, linking and the
new image binding remain future gates.

## Supported contract

Request/user/state captures are exactly 128/4096/8992 bytes. Request and state
are read-only; the mutable user capture is exclusive. Preserve the full u64
return: entry count or two's-complement errno. Shape refusals precede reads.

Request offsets 24/32/40 contain full64 ufds, low32 nfds and low32 timeout.
Only zero timeout is supported. Count above 512 returns -ENOSYS; this is a
one-page capacity, not RLIMIT_NOFILE or the eight-slot FD-table size.
Nonempty arrays must fit wholly in [0x600000,0x601000). Empty arrays ignore
ufds and do not read user/state content. No valid-shape NULL safety is claimed.

Pollfd is fd:s32/events:16/revents:16, eight bytes. Negative fd produces zero;
closed or out-of-table nonnegative fd produces POLLNVAL. Live regular-file
readiness is events & 0x145 regardless of access mode or EOF. Count nonzero
entries, including duplicates. Only the two revents bytes change. The eight
whole FD/OFD validator helpers retain their bodies, with only symbol and
read-only parameter adaptation. Surrounding frame/staging copies still occur.

## Source and future verification

Thirteen whole gregkh/linux 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d files and
twenty-one regions document the semantics. This is not a compilable closure
for the Linux syscall; the Python model is not an original-C oracle.
Linux comparison assumes admitted RLIMIT_NOFILE and memory, quiescent ordinary
files without custom poll callbacks, no pending signal/forced interruption,
and no allocation failure. No usercopy access-order equivalence is claimed.

Root-owned future source commands:
    python -I -B tools/author_x86_vfs_poll_zero_v1.py --check --root WORKTREE
    python -I -B tests/x86_vfs_poll_zero_v1_cases.py --root WORKTREE --check-sources --report FRESH/cases-report.json

The author permits only exact original production files or exact candidates.
--write creates new leaf/patch files only. --check --require-integrated requires
both production candidates after a separate reviewed installation.
Planned definitions: 115 ordinary, 18 raw metadata, five retained steps and
62 protected cases. They are not actual observations. First native gates must
preserve complete owners, full returns, protected no-access refusals, sealed
text, wrong-return controls and saved replay. A fresh 104-object/image proof
is required; old boots and admission evidence are not that new result.
