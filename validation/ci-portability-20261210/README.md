# Native VFS oracle portability and QEMU command selection

Source fix: [`793531d8bbd27faa3dd3d9f87320ccc3fb6c9fb7`](https://github.com/TrillionniumFoundation/HeptaKernel/commit/793531d8bbd27faa3dd3d9f87320ccc3fb6c9fb7).

The original [linked I/O CI run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48496357321)
failed while preparing its Linux reference: its temporary filesystem refused
`lseek(fd, LLONG_MAX, SEEK_SET)`. The reference never reached the corresponding
HIA comparison. The repaired comparator explicitly uses a memfd shmem file,
reopens it with each requested access mode and append flag, and independently
checks those flags, every backing byte, file size and the aliased cursor.

The retained causal regression executes the original and repaired comparator
against the **same native shared object and TMPDIR**. The original returns 1
at the setup assertion; the repaired comparator returns 0 and completes all
108 historical and boundary comparisons. Both source files, commands,
stdout/stderr and object identity are in `filesystem-regression/` in the
archive. No test expectation was relaxed or skipped.

The complete local native host campaign also passed 4,735 full state/user
comparisons, 36 protected-memory calls, 20 normally returning compiled
incorrect controls, 432 raw Linux I/O comparisons and 108 ordering comparisons.
`native-oracle-suite/` retains its original report, frozen source inputs,
compiled objects, shared libraries, HIA control sources and child outputs.
These are the actual original test artifacts; the archive does not expand
aggregate counters into invented per-call records.

The separate [native exec return CI failure](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48496357344)
occurred before QEMU execution because a bare PATH command was resolved as a
nonexistent path under the working directory. The same source commit resolves
the executable before changing directories in all three return campaigns.
Its dedicated launcher tests and remote workflow execution have their own
evidence; this archive retains the original CI log for diagnosis only.

## Archive integrity and scope

`manifest.json` names every retained file with its exact length and SHA-256.
`receipt.json` binds the compressed archive and manifest and records a complete
archive readback against every manifest row. CI logs are captured as UTF-8
text with line endings normalized to LF; original source and binary artifacts
retain their exact bytes. Extraction is optional:

```sh
mkdir ci-portability-originals
tar -xzf originals.tar.gz -C ci-portability-originals
```

This evidence covers the host comparator and a reproduced setup failure.
It supplies no new guest-execution result and does not assert that queued
remote workflows passed. The separately observed Linux ELF `SIGILL` in other
guest harnesses remains unresolved. Full Linux acceptance remains **HOLD**.
