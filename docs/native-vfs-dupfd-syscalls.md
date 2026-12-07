# Native canonical F_DUPFD and F_DUPFD_CLOEXEC

`src/x86_vfs_dupfd_syscalls.hepta` connects saved x86-64 syscall registers to
the canonical eight-descriptor VFS for `fcntl(fd, F_DUPFD, minimum)` and
`fcntl(fd, F_DUPFD_CLOEXEC, minimum)`. The compiled HIA entry selects the lowest
free descriptor at or above the supplied minimum, publishes an independent
descriptor flag, and increments the shared open-file-description reference count
and epoch. It preserves the shared cursor, access mode, append mode, source
descriptor flags, and both inodes' contents.

This is a finite canonical VFS operation. It requires exclusive ownership of the
state during the call. General Linux acceptance remains **HOLD**: this slice does
not provide unbounded descriptor tables, concurrent publication, all fcntl
commands, `F_SETFL`, or a general process/exec implementation.

## Entry and state contract

The ordinary Core compiler exports the first function as `f0`; guest linking
aliases it to the existing `native_vfs_scalar_syscalls` transport symbol. The
entry uses three disjoint caller-owned buffers:

| Buffer | Exact length | Meaning |
| --- | ---: | --- |
| `q:readbuf` | 128 | Existing saved-register record; syscall number at 0, RDI at 24, RSI at 32, RDX at 40 |
| `r:mutbuf` | 96 | Full-width result in bytes 0–7; bytes 8–95 cleared on an admitted request |
| `s:mutbuf` | 8992 | Eight FD rows, eight flag sidecars, eight OFDs, and two bounded RAM inodes |

Wrong buffer lengths return Core status 1 without touching buffer contents.
The syscall number must equal the complete 64-bit value 72. Command, descriptor,
and minimum use their low 32 bits, matching the raw Linux x86-64 boundary tested
here. Command 0 is F_DUPFD; command 1030 is F_DUPFD_CLOEXEC. Other requests use the
unchanged F_SETFD/scalar closure, including its existing seek, GETFD, SETFD, and
unsupported-request behavior. In particular, importing the lifecycle helpers
does not add `dup` or `close` admission to this entry.

An admitted duplicate returns Core status 0 even when the syscall result is a
negative errno. Before allocating, HIA validates the complete canonical graph:
FD fields and sidecars, OFD references and modes, and the bounded inode sizes.
A malformed graph gives `-EIO`, with the entire state unchanged. For a valid
graph the decision order is:

1. An out-of-range or closed source descriptor gives `-EBADF`.
2. A minimum outside 0–7, including a negative low 32-bit value, gives `-EINVAL`.
3. A saturated source OFD epoch gives the existing bounded policy `-EOVERFLOW`.
4. No free descriptor at or above the minimum gives `-EMFILE`.
5. The first free descriptor must have generation less than `UINT64_MAX-1`.
   Otherwise it gives `-EOVERFLOW`; it does not silently skip to a later slot.

The destination generation advances once, retaining headroom for a future close.
The referenced OFD epoch and reference count each advance once. F_DUPFD writes
destination CLOEXEC=0; F_DUPFD_CLOEXEC writes CLOEXEC=1. Source descriptor flags
remain independent even though both descriptors refer to the same OFD. The
generation and epoch exhaustion rules are this repository's bounded policy, not
a claim about Linux's hidden implementation counters.

The successful write set is the selected FD's three live fields and its two-word
sidecar, plus the source OFD record. The publisher preserves values in that OFD
which duplication does not change. No inode word is written. An error leaves all
8992 state bytes unchanged. The reply is scratch space while HIA plans the
operation and is normalized before returning; callers must not interpret it as
a persistent publication token or use it concurrently.

## Reused native closure

The source has 58 functions and 252 blocks. Four functions implement the new
entry, minimum search, plan, and publication adapter. The complete 27-function
F_SETFD closure and complete 27-function lifecycle closure are embedded
byte-for-byte. `tests/vfs_dupfd_syscall_support.py` checks those exact payloads,
their original helper bindings, and all three publication-adapter edits:
function rename and two explicit constant-dup operations.

Those constants matter: the original lifecycle helper relies on its entry
admitting only syscall 3 or 32. Passing syscall 72 through its fallback would
reuse an unstated operation assumption. The new publisher explicitly selects
duplication and otherwise retains the established native publication body.

The locked ordinary Core compiler produces 86,505 native text bytes from the
new closure. The host suite compiles each subject twice with an empty PATH,
requires identical objects, rejects undefined symbols, and verifies that the
loaded shared object's text is identical. The guest suites also verify each
linked native object's exact text in the executable and Multiboot image.

## Qualification

The complete reports and original machine evidence are under
`validation/native-vfs-dupfd-syscalls-20261207/`. Development reruns are retained
as development evidence and do not add to the following qualification counts.

| Boundary | Final coverage |
| --- | --- |
| Ordinary native differential | 103,590 cases: 102,400 allocation combinations, 72 generation boundaries, 280 register boundaries, 60 canonical-field perturbations, 724 inherited scalar cases, 54 inherited SETFD cases |
| Independent original native implementations | All 102,400 allocation cases also compared against the original native FD-prefix fcntl owner; all 10,240 minimum-zero cases also compared against the original full canonical owner and native flag setter |
| Composed native lifetime | 24 open, duplicate, flag, read, close, and reuse calls with complete canonical state comparison |
| Guarded native memory | 30 calls: 16 exact start/end boundaries, eight with the inode suffix read-only, four inaccessible shape refusals, one unsupported full syscall number, one unsupported command with inaccessible state |
| Raw host Linux allocation | 1,600 calls over eight occupancy patterns, ten source values, ten minimum values, and both commands; observes destination/source flags and shared cursor |
| Actual PC/Q35 SYSCALL | Two positive guests, each 77 captured calls, 51 native fcntl calls, and 24 duplicates including 12 CLOEXEC duplicates |
| Actual PC/Q35 file exec | Two positive guests, each 53 CPL3 calls, 18 native fcntl calls, and four duplicates including two CLOEXEC duplicates |
| Compiled controls | 16 ordinary native controls; four of those controls exercised on both guest boards; omitted native exec publication exercised on both boards |

There are 14 final VM runs: four positive and ten controlled failures. Positive
guests total 260 CPL3 calls, including 138 native fcntl calls and 56 duplicates,
28 of them F_DUPFD_CLOEXEC. The two syscall guests capture 154 calls using the
native raw-capture path. The two exec guests use the retained legacy capture
boundary for their 106 calls; their syscall decision and publication remain
native HIA. These numbers must not be described as 260 native raw captures.

### Allocation and lifetime observations

The 77-call program starts with a CLOEXEC source and intentionally leaves gaps
below several requested minima. It fills all eight slots, observes EMFILE versus
EINVAL and invalid-source precedence, tests high register halves, changes one
alias flag through inherited SETFD, closes and reuses selected slots, and reads
through several aliases to demonstrate one shared advancing cursor. It then
closes every alias and opens the other file to verify reuse and fresh flags.

Every fcntl call records the entire saved input, reply, and 8992-byte state before
and after the actual native call. The receipt joins that observation to the raw
capture and return, verifies the exact pointer identities, compares the complete
state with an independent model, and checks the allowed write set. A separate
77-call raw Linux process runs the same observable sequence using private FDs
32–39 and RLIMIT_NOFILE=40; all calls match after the explicit FD translation.

The four real guest controls ignore the requested minimum, omit CLOEXEC, omit
the OFD reference increment, or corrupt the final inode byte. Each is a separately
compiled native source. The first three cause the expected user mismatch at a
specific call; the last completes the user program but fails the complete state
observer. The receipt requires the exact terminal RIP, CPL3 exception trace,
result, marker, and process status. Merely reaching an exception or exiting QEMU
does not qualify a controlled failure.

### Actual exec effects

The exec program uses F_DUPFD to create aliases 2 and 6 and F_DUPFD_CLOEXEC to
create aliases 3 and 7. It checks their independent flags before exec. Both plain
aliases survive the actual native exec publication; the new ELF explicitly
checks that descriptors 1, 3, 5, and 7 are closed. It verifies retained cursors,
reads the executable through a surviving descriptor, and writes `UVGOEXEC` to
the other file through the surviving shared OFD. Five preceding failed exec
attempts retain the entire 9024-byte state and image mapping.

Only isolated workspace copies of the existing assembly fixtures are derived.
The exec bridge copies the existing 120 captured bytes to a 128-byte ABI record
with one zero padding word, then calls the same native entry. The underlying
state is 9024 bytes; the entry is supplied its exact 8992-byte canonical prefix.
The observer records all 9024 bytes and verifies that the trailing exec pin is
unchanged by every fcntl operation. The final complete state is emitted by an
independent read-only observer after the new ELF's real exit syscall. The new
ELF is the existing program plus one GETFD check for descriptor 7; the same bytes
run successfully under raw Linux execve after the same 31-call prefix.

The control omitting native exec's CLOEXEC publication enters the new ELF but
fails at its first post-exec GETFD. It therefore checks the actual publication
effect, rather than crediting a model-only close operation. This qualification
does not combine the native raw-capture entry and the legacy file-exec fixture.
That integration is a separate boundary.

## Reproduction and provenance

The standalone include keeps this slice usable before top-level integration:

```sh
make -f Makefile -f tools/vfs_native_dupfd_syscalls.mk -j3 \
  test-vfs-dupfd-syscalls \
  test-guest-native-vfs-dupfd-syscalls \
  test-guest-native-vfs-dupfd-exec \
  HEPTA_COMPILER=/absolute/path/to/ordinary-Core-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-profile \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-capture-profile \
  QEMU=/absolute/path/to/pinned-qemu-launcher \
  QEMU_BINARY=/absolute/path/to/pinned-qemu-system-x86_64
```

Use fresh `NATIVE_VFS_DUPFD_HOST_OUTPUT`, `NATIVE_VFS_DUPFD_GUEST_OUTPUT`, and
`NATIVE_VFS_DUPFD_EXEC_OUTPUT` directories. Each suite freezes its actual sources
and execution tools, rereads them at completion, and preserves raw evidence.
Guest suites run in separate workspace copies so derivations never alter the
shared architecture files.

One earlier host qualification correctly remained FAIL because its Linux
fixture incorrectly expected a seekable cursor from `/dev/null`. The fixture
was corrected to use a real temporary regular file; no production HIA changed.
That failed report and diagnostic are retained and receive no PASS credit.

Linux observable semantics are checked directly here and can also be compared
with the primary [fcntl manual source](https://kernel.googlesource.com/pub/scm/docs/man-pages/man-pages/+/52b7bab3a44fb5d2d464fa8acd6beee3b62269aa/man/man2/fcntl.2)
and [Linux 6.18 stable FD allocator](https://kernel.googlesource.com/pub/scm/linux/kernel/git/stable/linux.git/+/refs/heads/linux-6.18.y/fs/file.c).
Linux does not expose this canonical state's generations or epochs; those are
validated against the existing native owners and bounded state model.
