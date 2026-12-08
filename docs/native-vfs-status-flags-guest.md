# Native file status flags after actual exec

The separate `tests/test_guest_native_vfs_status_flags.py` workload qualifies
`F_GETFL` and bounded `O_APPEND` `F_SETFL` through the default native unified
VFS router after actual file-backed exec. The identical 3,698-byte static ELF
also executes successfully on Linux. The original unified-router and
descriptor-replacement guest tests remain unchanged.

This closes the actual post-exec integration check for the status-flags
provider. **Full Linux acceptance remains HOLD.** The result retains the
existing supplied-buffer, bounded RAM-file and private-staging assumptions;
it does not establish general faultable user copy or general file-status
semantics.

## Observable workload

The new workload retains the original pre-exec descriptor and exec checks,
the large full-width seek and cursor restoration, and the mixed sequential
and positional I/O history. Three status reads replace six initial GETFD
probes in this separate specialization, leaving room within the original
3,840-byte executable admission bound. Those original GETFD probes remain
covered by the unchanged original guest test.

There are 77 raw syscall entries: 38 in the original image, including the
successful exec, followed by 39 syscall sites in the executed file. The
status operations execute real CPL3 `SYSCALL` instructions:

| Phase | Operation | Independently checked result |
| --- | --- | --- |
| 40–42 | F_GETFL on fd2, fd4 and fd6 | `32770`, `32768`, `32768` for read/write and read-only access |
| 58–60 | Open beta through independent fd0, pwrite `!` at offset 7, F_GETFL | Append is initially clear; its cursor remains 0 |
| 61 | dup(fd0) → fd1 | fd0/fd1 share an OFD distinct from fd2 |
| 62 | F_SETFL(fd1, O_APPEND) | Return 0; only that OFD's epoch and flags change |
| 63 | F_GETFL(fd0) | `33794`, observing append through the alias |
| 64 | write(fd0, `S`, 1) | Writes at EOF 8 despite cursor 0, then shared cursor becomes 9 |
| 65–66 | F_SETFL(fd0, 0), F_GETFL(fd1) | Return 0, then `32770`; restoration is shared |
| 67 | pwrite(fd1, `U`, 1, 0) | Writes at explicit offset 0, preserves cursor 9 and file size |
| 68 | F_GETFL(fd2) | `32770`; independently opened OFD remains clear |
| 69–76 | Remaining mixed I/O, close and exit | Exact file bytes, cursors, references, generations and exit match |

The final beta file is twelve bytes, hex `5556575859474f2153007879`
(`UVWXYGO!S\0xy`). fd0's final cursor is 9; fd2's final cursor is 5. Both
of these descriptions have append clear. The final contents are calculated
by the independent state history and separately observed from the Linux
file after the identical ELF exits with status 0.

The model uses the original object-level VFS operations and the independent
`model_flags` operation. It computes all 9,024 bytes before and after every
call, including inode generations and the 32-byte exec pin. It never adds a
constant epoch delta or patches a baseline final-state byte string. Complete
model-only histories are saved before guest execution. For the skipped-store
control, a separately labeled fault model omits the one flag store while
retaining the real setter's epoch publication.

## Native transport and object custody

The workload retains the exact unified transport checks:

- Full 160-byte incoming raw capture, 128-byte canonical saved frame and
  160-byte selected return frame; original incoming syscall numbers have
  nonzero high 32 bits.
- One native packet call, native stage-in, native router call and native
  stage-out for every routed request, with immediate P/I/R/O records.
- Exact 224-byte call root, 4,192-byte private arena, 9,024-byte state root
  and 4,096-byte actual user window, including guards and adjacent stack
  bytes. The private 96-byte reply tail is outside the user window.
- Complete state and arena comparisons, unchanged saved request bytes,
  unchanged exec pin during VFS calls, and original exec/exit owners.
- The native prelink gate and static linker consume the same sealed object
  bytes. Linked text is checked against admitted objects, and original
  source, object and execution-tool identities are reread.

The production base has 11 objects, 21 ABI records and 10 relocations.
Adding the unchanged packet and staging owners yields **13 objects,
24 records and 10 relocations**. Guest counts are derived from the base
receipt. The status control adds its separately compiled provider and router
to the retained production objects; it does not replace the evidence for the
production provider.

## Named results and controls

Each case runs on both PC and Q35 under QEMU TCG. The two production runs
have 154 raw captures, 140 unified routes, 280 native staging calls and
560 immediate P/I/R/O records. These are the positive execution counts.

| Case | Per-board outcome | Exact observed boundary |
| --- | --- | --- |
| Production workload | PASS; process exit 45 | 77 captures, 70 routed calls; all expected state/user bytes match |
| `router-truncate-u64` | DETECTED; exit 35 | Phase 38 returns 13 instead of 4294967309; precise CPL3 #UD at `exec_bad` |
| `stage-out-half` | DETECTED; exit 35 | Phase 46 returns the correct read result, but user bytes 2048–2051 are unchanged; precise CPL3 #UD |
| `skip-flag-publication` | DETECTED; exit 35 | Setter returns 0 at phase 62 with the flags byte missing; alias getter fails at phase 63 |
| `private-reply-probe` | REFUSED; exit 35 | Actual CPL3 private-tail load produces #PF vector 14, error 5, with exact CR2 and hardware frame |

The three returning controls and the private-access refusal are named
negative-control outcomes. They are not added to the two positive workload
passes. There are ten guest executions total, each with one actual exec
publication.

The status mutation changes only the native `publish_flags` store into a
normal-return constant. A separately compiled router calls that provider
only after exec. The setter's epoch still advances and its result is 0, so
the user program continues. Complete state observation detects the omitted
flag at phase 62; the next F_GETFL through fd0 returns `32770` instead of
`33794`. The test checks the full-width result difference of `1024`, the
single changed state byte, reply-tail byte 1 and the final register/fault
context. All four native transport stages have returned normally.

The private probe uses a separate 3,711-byte ELF containing the actual
private-address load. Its retained address-discovery build and same-size
relink confirm that the probed address is the private reply tail. The fault
receipt includes the hardware frame, CR2, all fifteen pre-fault general
registers and the admitted startup-frame comparison.

## Evidence and reproduction

The complete checkpoint is
[`validation/native-vfs-status-flags-guest-20261208/`](../validation/native-vfs-status-flags-guest-20261208/).
Its README and machine-readable summary distinguish positive runs, returning
controls, the private-fault refusal and the separate Linux/model preflight.
The archive retains both complete isolated workspaces, every guest artifact,
all ten raw/frame/stage/trace streams, original and derived fixtures,
compiled/control objects, model snapshots, command logs and the Linux
reference. It also freezes all sources in the union of the top guest input
map and recursively discovered nested-builder source maps.

The recorded guest-test source has SHA-256
`504f8c3a8e7ef37a08a95f49dfef70dd2f2c7d882fa277eacce8d7029196504c`.
The positive static ELF has SHA-256
`9f35464161f2edc74d7df755031def5a7fd0450d4303139067dca55b5e2038ac`.
The archive manifest records each file's exact bytes, SHA-256 and mode;
`verify-evidence.py` checks them and can additionally reread original paths
or verify a fresh extraction.

With the locked toolchains provisioned, run the new make target:

```sh
make test-guest-native-vfs-status-flags \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/link-views \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/absolute/path/to/link-subviews \
  QEMU=/absolute/path/to/qemu-launcher \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64 \
  NATIVE_VFS_STATUS_FLAGS_GUEST_OUTPUT=build/native-vfs-status-flags-guest-fresh
```

The actual command and observed exit status are also retained in the
checkpoint. Tool binaries are identified by the validated toolchain receipts;
the archive is qualification evidence, not an installation of those external
toolchains.

Only O_APPEND is mutable in the represented status-flags state. The
[provider contract](native-vfs-status-flags-syscalls.md) records the explicit
unrepresented O_NONBLOCK/O_DIRECT/O_NOATIME refusals, generation bounds and
exclusive-ownership assumption. This guest workload does not claim those
refusals as Linux-equivalent behavior. General VFS, concurrent process
ownership, faultable copies and complete system acceptance remain open.
