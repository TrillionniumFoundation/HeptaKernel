# Linux reference: same FD number in two process tables (HOLD)

The two processes are created using Linux `fork`. Each holds the **same
numeric descriptor** and opens the **same inode**, but in the independent
case the child closes the inherited descriptor and opens the file again.
An explicit request/reply protocol on a private socket orders operations.
There are no timing-based assumptions about which process reads or closes
first.

The parent seeks to byte offset 1 before the fork, and the child sets its
offset to 4 after reopening. The child's read returns `e` and the parent's
subsequent read returns `b`. Their cursors are now 5 and 2 respectively.
For comparison, if the child retains the inherited open description,
its seek changes the parent's cursor too. The same two reads return
`e`, `f` and both processes report offset 6.

Each mode exercises 32 parent-first and 32 child-first close histories.
Immediately after its close, each process verifies `EBADF` on a fresh
local read. The surviving process reads through the still-live number:
`f` when the parent closes first, or `c` when the child closes first
in the independent mode; `g` either way with the shared cursor. Thus the
shared-offset comparison also shows that two descriptor tables can close
independently without necessarily having different open descriptions.

Run from the repository root on Linux:

```sh
timeout 30s python3 -I -S -B tests/test_linux_fd_table_isolation.py
```

This host oracle complements the HIA [two-table lifetime snapshot](vfs-fd-cross-table-hold.md),
whose Linux comparison uses a shared description, and the current
[single-table guest close fixture](vfs-guest-close.md). It does not
establish that two runnable guest processes already own separate
descriptor tables, or prove guest scheduling, SMP, or reclamation.
