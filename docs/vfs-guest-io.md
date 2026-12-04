# Variable-length native I/O through actual CPL3

This checkpoint executes native HIA `read`, `write` and bounded RAM-file
`lseek` behind a real x86-64 `SYSCALL` / `SYSRETQ` path. It extends the earlier
one-byte guest fixtures with requests from zero through 4096 bytes, a complete
requested-span admission check, private staging, and checked publication.

The guest has four fixed descriptors and three RAM objects. Descriptors 0 and
1 refer to the same object and therefore share a cursor. Descriptor 2 is
read-only. Descriptor 3 starts near its object's capacity. The fixture is an
exclusive-owner, already-mapped environment. Assembly still performs privilege
entry/return, object selection, request wiring and independent observation.
`all_target_code_hia` remains false and full Linux acceptance remains **HOLD**.

## Native ownership

| Source | Responsibility |
| --- | --- |
| `src/vfs_fd_route.hepta` | Descriptor generation, live object and access-mode checks |
| `src/x86_guest_io_admit.hepta` | Complete requested user-span admission and bounded count |
| `src/x86_guest_io_copy.hepta` | Checked bulk staging of state and write input |
| `src/vfs_ram_file.hepta` | Existing variable-length RAM-file transition on private state |
| `src/x86_guest_io_commit.hepta` | Entire reply/state/payload preflight and final native publication |
| `src/vfs_ram_file_seek.hepta` | Existing bounded SET/CUR/END seek, signed offset handling and generation |

The adapter normalizes the descriptor to the low 32 bits, as the Linux `int fd`
argument requires, while restoring the complete original argument register on
return. A high-half descriptor case is checked by both the guest and Linux.
Descriptor access is checked before user-span admission, including an invalid
pointer supplied to a read-only descriptor for `write`.

## Admission contract

`guest_io_admit(nr, address, count, base, span)` returns an admitted byte count
or a 64-bit negative errno. Supported operation numbers are 0 and 1. The
descriptor-backed fixture supplies the already-mapped window
`[0x600000, 0x601000)`; native code does not infer mappings from a pointer.

The base must be at least 4096 and below the lower-canonical ceiling `2^47`.
The supplied span is at most 4096 bytes and cannot cross that ceiling. The
requested count is at most 4096. For a positive count, the entire requested
span must fit in the supplied window. Comparisons and subtraction establish
the remaining space without constructing an overflowing `address + count`.

For a zero count, a lower-canonical address, including null or an unmapped
address, is accepted without dereferencing it. A non-user address such as
`UINT64_MAX` is rejected even at zero length. An unsupported operation returns
`-ENOSYS`; an oversized count returns `-EINVAL`; an invalid span returns
`-EFAULT`. These are bounded fixture policies. In particular, whole-span
preflight is stronger than Linux's potentially partial user-copy behavior.

## Staging and publication

The real file state is 4120 bytes: three little-endian `u64` values
`(generation, size, position)` followed by a 4096-byte backing area. The
existing RAM operation runs on a private copy of that complete state. Write
input is copied from the admitted user span into a private request by native
HIA. Neither copy is performed by a functional assembly `rep movsb` loop.

The new commit subject receives three buffers: an immutable transaction, the
real file state, and the exact requested user span. Its transaction is exactly
8288 bytes:

| Byte offset | Length | Meaning |
| --- | ---: | --- |
| 0 | 40 | Operation, requested count, old generation, old size, old position |
| 40 | 4128 | Native RAM reply: status, amount, next position, next generation, read payload |
| 4168 | 4120 | Complete staged file state |

The commit preflight checks all buffer lengths, operation and count bounds,
the complete old-state header, the expected transfer amount, exact generation
and cursor changes, reply fields and staged header. It then checks every byte
of the staged backing area against the real old state and, for writes, the
original user input. The comparison includes the unchanged tail and any new
zero-filled gap. Read reply payload bytes are separately checked against the
real file contents.

Only after all those checks succeed does native code copy read bytes into the
user span and publish the complete staged state. It copies exactly the returned
amount to the user, preserving the remainder of a partial read request. Zero
count and EOF success perform no stores at all. A full-capacity nonempty write
is checked as the existing native status 7 transition and returns `-ENOSPC`
without stores. Any malformed reply, inconsistent staged state, or exhausted
generation for a nonempty transition returns `-EIO` without publishing.

This ordering prevents a malformed *staged* operation from advancing the real
cursor before validation. It is not a general rollback protocol for hardware
faults during final publication. Its preconditions include exclusive ownership,
disjoint transaction/state/user buffers, stable mapped user memory, and no
concurrent mutation of user input or file state. There is no claim here of SMP
linearizability, arbitrary page fault recovery, pinning, or copy-on-write support.

## Actual user-mode observations

`arch/x86_64/vfs_guest_io_user.inc.S` contains 43 genuine `SYSCALL` instructions.
Every return checks the result, every preserved general register, all supplied
argument registers, the user stack pointer and its canary. Successful reads are
checked by CPL3 loads, including the unchanged remainder of the user page.

The sequence covers:

- Zero-length read and write with null pointers, and rejection of a non-user
  address even with zero length.
- A five-byte write, a seven-byte read through its alias, a native seek through
  the alias, and readback of the written bytes through the original descriptor.
- A partial read at EOF, an empty EOF read, and a complete 4096-byte patterned
  read from a different object.
- Page-end writes, invalid lower/upper spans, arithmetic-overflow addresses,
  oversized counts, invalid descriptors, and denied writes.
- A six-byte partial write at capacity from a 16-byte request, the subsequent
  full-capacity refusal, and native seek/readback of those exact bytes.
- Seeking beyond EOF, one-byte extension with a fully zero-filled gap, reading
  the gap through the alias, and a 4031-byte partial write from a 4096-byte
  request followed by a 4032-byte readback.
- Bounded SET/CUR/END seeks, a negative absolute seek, an unknown seek mode and
  an unknown syscall number.

The successful final `UD2` is executed by CPL3 at a known offset in the actual
copied user image. The supervisor observer verifies the hardware privilege
frame, the live TSS stack, all descriptor rows, every byte of all three final
file states, and guard words around mutable regions. QEMU's interrupt trace
must contain that exact CPL3 `#UD`; serial text alone cannot pass the gate.

## Negative controls

Fourteen images run on both PC and Q35, for 28 actual emulator observations.
One image is positive. Seven change independently compiled native HIA bytes:
wrong RAM cursor, omitted RAM write, omitted bulk copy, omitted user publication,
omitted state publication, bypassed range tail check and denied-mode bypass.
Six adapter controls corrupt reply status/count/payload, corrupt the last staged
byte or staged cursor, or omit preservation of `r12`.

All negative images must reach the exact CPL3 failure `UD2` with their expected
syscall count. Timeouts, unrelated faults and a supervisor-only failure are not
accepted as successful negative tests. For malformed reply/staging cases and
the failed staging mutations, independent full-state and full-user-page
snapshots must also prove unchanged contents before returning `-EIO` to user
mode. The snapshot code is observer-only and is never used to supply a result.

The native host campaign separately checks 1176 admission inputs, 24 copy
shapes, 230 commit/model comparisons, and 11 protected-memory executions. The
protected cases place buffers against inaccessible guard pages, make the
transaction read-only, make both destination state and user memory read-only
on late rejection, and use inaccessible user memory for zero/EOF success. Six
separate native mutations must fail those independent campaigns.

## Linux comparison and its limits

The Linux reference uses actual raw x86-64 syscalls on private descriptors
32 through 35. Two descriptors are actual `dup2` aliases. It checks 34 matching
calls, full user-page contents, final file bytes, and the shared final cursors.
The reference temporarily sets a real 4096-byte `RLIMIT_FSIZE`, which reproduces
the partial-write amounts, and restores both the process limit and `SIGXFSZ`
disposition before writing its report.

Eight guest phases test the stricter one-page range or 4096-byte count policy
and are explicitly excluded from Linux parity. The full-capacity error is also
recorded separately: the Linux resource limit reports `EFBIG`, while the RAM
object reports `ENOSPC`. This difference is neither ignored nor counted as a
matching Linux call. The fixture does not implement general Linux file-size,
user-copy, seek-data/hole, filesystem, device, locking or signal semantics.

## Reproduction and evidence

```sh
make test-guest-io-native test-guest-io \
  HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler" \
  QEMU=qemu-system-x86_64
```

Both builders require the existing locked core compiler hash
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`.
The guest builder compiles every native input twice with an empty `PATH`,
rejects undefined native symbols, and verifies that symbol renaming changes
no `.text` bytes. All 25 complete native object text sections must match the
linked ELF and final Multiboot image byte for byte. It also verifies each actual
`SYSCALL`, its immediate return site, and both actual user `UD2` instructions.
The observer rechecks source, object, ELF and image digests before execution.

Generated evidence is `build/guest-io-native-report.json`,
`build/guest-io-build-report.json`, `build/guest-io-linux-oracle.json` and
`build/guest-io-report.json`, with per-image objects, logs and interrupt traces.
The dedicated `vfs-guest-io.yml` workflow retains these artifacts. Passing this
checkpoint closes the bounded variable-length CPL3 read/write composition gap;
it does not close the full Linux replacement goal.
