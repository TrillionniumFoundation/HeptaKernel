# Linux-number native I/O entry: complete local host evidence

The final local `make test-linux-vfs-io` campaign returned 0 and reported
**PASS** with 3,221 complete-state comparisons, 137 independent Python
inode/OFD history calls, 60 protected-memory calls, 72 actual Linux syscall
comparisons and seven normally returning compiled controls detected.

`report.json.gz` is the exact final report. `host-r2-artifacts.tar.xz` retains
every regular file from the final output directory, including all input source
snapshots, four production ELF objects, linked libraries, complete native-gate
buffers, compiler output, control objects and raw Linux/guard worker results.
`artifact-index.json.gz` records each member's complete length and SHA-256.
All archived bytes were read back and matched their originals before this
publication. `summary.json` records the exact report identity and counts.

The completed invocation was:

```sh
make test-linux-vfs-io \
  HEPTA_COMPILER=/tmp/heptakernel-tools/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/tmp/heptakernel-tools/views \
  NATIVE_LINUX_VFS_IO_HOST_OUTPUT=/tmp/heptakernel-linux-entry-build/host-r2
```

The Core and borrowed-view compiler artifacts were restored from the
repository's retained original qualification archives and validated against
their unchanged locks before use. This records current native compilation,
linking and execution, not a new compiler bootstrap or remote CI result.

The production entry owns a mutable 128-byte **working copy**. Its caller must
retain the original capture separately. It changes only request bytes 4–7
after all shape checks, then calls the unchanged strict linked dispatcher and
unchanged I/O providers. The
[interface document](../../docs/native-linux-vfs-io.md) describes that bounded
contract, including the fixed user window and complete 9,024-byte state.

No guest execution is counted by this host report. General kernel ownership,
faultable memory, remaining syscalls and all other whole-kernel requirements
remain unfinished. Full Linux acceptance stays **HOLD**.
