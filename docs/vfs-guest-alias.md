# Guest ordinary read through descriptor aliases (HOLD)

Parent: #351, e70dc1b853791af1c3735e4c8bf79e72fc157b3d. The guest starts
with three slots: A in slot 0 and the same B description in slots 1 and 2.
One actual CPL3 program issues Linux x86-64 read (0) and dup2 (33), making
eight SYSCALL/SYSRETQ round trips before an independent UD2 observer.
It checks each return value and each user buffer word, including the
adjacent canary. A direct Linux file-descriptor run makes calls in the same
order and independently checks the bytes and final cursor positions.

1. Read A through 0 and B through 1: a, U.
2. Replace occupied slot 1 with an alias of slot 0; return 1.
3. Read through slots 1, 2, 0: b, V, c. This shows the common A cursor
   across its two slots and B's surviving alias at its original cursor.
4. Read EOF through slots 1 and 2 without changing the user buffer.
   Final descriptor cursors are 3, 3, and 2, respectively.

The native HIA FD route, occupied replacement, and ordinary RAM-file
operation are built from their original sources. Replacement advances
only the destination cookie; the superseded cookie must immediately
receive EBADF from the same HIA route. The independent observer checks
both backing records and the complete three-slot table. The bounded
assembly adapter supplies fixed backing records, resolves opaque IDs,
adapts the result and copies at most one byte to a fixed validated
user address. The HIA RAM operation advances the cursor, rather than an
assembly-emulated read or positional read.

Two isolated compiled controls change the native cursor increment or
omit the destination object's write. Both must trigger the actual CPL3
comparison failure on PC and Q35, not an incidental trap or timeout.

Run on Linux from the repository root:

```sh
python3 -I -S -B tests/build_guest_alias.py /absolute/path/to/native-compiler
python3 -I -S -B tests/test_guest_alias.py qemu-system-x86_64
```

This is one exclusive serialized x86-64 guest with preseeded, permanently
allocated objects. It does not prove reclaim/refcount behavior, reference
synchronization or atomicity for racing observers, FD flags, self-dup2,
regular open/close, arbitrary user buffers or counts, or full Linux
syscall coverage. No production gate or obligation is changed.
