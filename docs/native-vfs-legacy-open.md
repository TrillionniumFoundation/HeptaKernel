# Native legacy open using the canonical openat owner

`src/x86_vfs_legacy_open.hepta` implements the native x86-64 syscall-2 adapter
for existing files in the bounded canonical RAM-file graph. The adapter is HIA
compiled directly by the locked subviews compiler. Its only external call is to
the unchanged `vfs_open_syscalls` HIA provider. File lookup, FD/OFD publication,
truncation, CLOEXEC, append and executable-pin enforcement retain that owner's
existing semantics and source body.

The interface is `native_vfs_legacy_open(mutbuf, mutbuf, mutbuf) -> u32` with
224 request bytes, 4096 captured user bytes, and either 8992 canonical-state
bytes or 9024 bytes including the execution pin. Every view must be live,
stable and disjoint for the synchronous call. The request is exclusive mutable
scratch; it must not be the shared original hardware capture.

After checking all lengths and admitting syscall number 2 from the low 32 bits,
the adapter saves the five request words that need translation. It changes
RAX to 257, RDI to AT_FDCWD, and moves legacy RDI/RSI/RDX to openat
RSI/RDX/R10. It borrows the resulting request as read-only, invokes the original
openat provider, ends that borrow, and restores the five original words before
return. Thus all 224 request bytes, including unused registers and the namespace,
match their incoming values after successful calls and ordinary refusals. No
assembly code chooses a file, moves syscall arguments or publishes file state.

The existing openat owner interprets the low 32 bits of the flags. The supplied
mode register is transported to the openat mode position. The admitted existing-
file profile does not create files, so mode has no effect in this scope.
`O_CREAT`, general directory traversal, arbitrary pathname mappings, concurrent
mutation and the general Linux filesystem remain outside the qualified profile.
A provider trap cannot provide normal-return restoration; valid extents,
ownership and stable mappings are preconditions, as for the original owner.

## Build and qualification

The bundle builder separately compiles the adapter and original provider twice
with an empty PATH. The unchanged locked native prelink gate admits two objects,
three ABI records and one cross-object relocation. Linux sealed memfds bind those
admitted bytes to linking; complete relocated and loaded native text is checked.
The original openat provider body is byte-identical after the necessary profile
header and export declaration change.

The retained host campaign under
`validation/native-vfs-legacy-open-20261209/` passed:

| Evidence | Executed checks |
| --- | ---: |
| Independent full graph, FD occupancy, inode and executable-pin comparisons | 4096 |
| Boundary requests, epoch limits and corrupt-state comparisons with original native openat | 983 |
| Unknown-number and malformed-extent checks with unchanged full storage | 15 |
| Actual leading/trailing protected mappings, read-only user views and read-only refused state | 48 |
| Inaccessible-pointer size refusals | 4 |
| Unsupported-number read confined to word zero | 1 |
| Actual Linux raw `open` calls comparing file bytes, size, cursor, flags and CLOEXEC | 290 |
| Separately compiled semantic controls detected | 6 |

The Linux oracle executes both ordinary and nonzero-high32 syscall numbers and
flags. It also supplies zero, ordinary and all-one mode registers. The report
retains the actual host uname. Its references are observations of that host,
not a claim to have booted the repository's separately pinned Linux baseline.
The native state comparator checks every canonical byte and every request/user
byte; unknown numbers return ENOSYS, invalid view lengths return EIO, and ordinary
provider errors leave file state unchanged.

The six compiled controls select the wrong pathname or flags register, replace
AT_FDCWD, test a full-width syscall number, or fail to restore RAX or R10. Every
control compiles, links and returns normally; its exact result or byte difference
is detected. A compiler failure or crash does not count as a detected control.

Run the standalone Make fragment before it is included by the main Makefile:

```sh
make -f Makefile -f tools/vfs_legacy_open.mk test-vfs-legacy-open \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/subviews-compiler
```

This first receipt is host execution. Its `native_guest_executions` is zero.
Guest use through the common syscall entry needs its own execution receipt.
Full Linux acceptance remains `HOLD`; this adapter does not close the complete
Linux `open` obligation.

## Actual raw entry and file-exec guest

The `test-guest-native-vfs-legacy-open` target qualifies the adapter through the
common native syscall dispatcher. The fresh qualification retained in
`validation/native-vfs-legacy-open-20261209/guest-integrated-summary.json` passes
on both PC and Q35. Each board completes a 73-syscall program, including an
actual file-backed exec and 66 common native VFS routes.

The static CPL3 ELF issues three legacy open calls after exec: an inaccessible
pathname returns `EFAULT`, write-open of the currently executing inode returns
`ETXTBSY`, and opening beta with append returns FD 0. Subsequent native
positional I/O and descriptor duplication consume that published state. The
identical static ELF also executes successfully on Linux.

All six actual legacy open calls carry nonzero high syscall-number bits and a
nonzero, unused R10 witness distinct from the mode argument. The observer checks
raw160, canonical saved128, the entire request224, all 9024 canonical-state
bytes, the user page and private arena, and every full selected return frame.
Across both boards the fresh campaign observes 146 raw captures, 144 selected
returns and two actual exec publications. It uses the separately locked
24-object prelink gate and the live paging-mode guard in the exec publisher.
The guest follows the single-owner stable-page contract; this does not qualify
general fault recovery.

The full archive retains native objects, linked images, raw captures, private
state observations, trace logs and exact frozen source inputs. An earlier
observed success is recorded separately in `pre-reset-observation.json`; its
raw files were lost when the executor was replaced. It contributes no
additional executions to these fresh qualification counts.

```sh
make test-guest-native-vfs-legacy-open \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/capture-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/views-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/path/to/subviews-compiler \
  QEMU=/absolute/path/to/locked-qemu-launcher \
  QEMU_BINARY=/absolute/path/to/locked-qemu-binary
```
