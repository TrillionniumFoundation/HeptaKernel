# Native canonical ftruncate after actual file exec

`src/x86_vfs_truncate_syscalls.hepta` moves bounded `ftruncate` register decoding,
canonical graph admission, optional executable-pin admission, resize and result
publication into one native HIA call. The original multistage truncate path is
preserved for other configurations. The qualified native path does not invoke
the old plan/copy/RAM-truncate/commit bridge.

The ordinary locked Core compiler emits this entry directly. Its 29,134 source
bytes have SHA-256
`dd2d94fe126bccc8d594aec77bb5a1ed40bf6f261284b836da9aef24172b61fb`.
Its 22,411 native text bytes have SHA-256
`f5dce1b7b57df8213be13fa8634faa8b5e6bf663966bc4e29de4a337c1ae1efe`.
There are 19 functions and 82 blocks. Fourteen canonical-owner function bodies
are preserved apart from their explicit namespace. Two pin predicates preserve
their control flow while replacing raw state addresses with bounded views and
the existing canonical readers. The source-binding checker verifies every
adaptation against the original owners.

## Exact interface and ownership

The entry receives three mutually disjoint views under exclusive, stable
ownership:

| View | Exact admitted length | Meaning |
| --- | ---: | --- |
| `readbuf` request | 128 bytes | Original saved integer registers; syscall number at 0, RDI at 24, RSI at 32 |
| `mutbuf` reply | 96 bytes | Complete signed 64-bit result at byte 0, with all remaining bytes zero |
| `mutbuf` canonical state | 8992 or 9024 bytes | Eight descriptors and flag sidecars, eight OFDs, two 4096-byte RAM files, and optional 32-byte executable pin |

Wrong view lengths return status 1 without reading or modifying any buffer.
For admitted shapes the entry returns status 0 and writes the complete reply.
A full-width syscall number other than 77 returns `ENOSYS`; high bits are not
silently discarded. This explicit unsupported-entry result does not qualify
another Linux syscall.

The source never writes descriptor/OFD metadata, shared offsets, the other
inode or the executable pin. The original request is immutable. `ftruncate`
has no user-data pointer; the real guest also records its existing user page
before and after every call and requires byte identity.

## Admission and publication

The precise order is:

1. Check all view lengths and the full syscall number.
2. Decode signed 64-bit RSI. A negative length returns `EINVAL` before FD lookup.
3. Narrow RDI to its low 32 bits. A descriptor outside the eight-slot table
   returns `EBADF` without reading canonical state.
4. Validate the addressed descriptor row, generation-bound flags and its bounded
   link. Malformed internal rows return `EIO`; a valid closed row returns
   `EBADF`. A valid read-only descriptor returns `EINVAL`.
5. Validate the complete descriptor/OFD/inode graph before following its inode
   identity. A bad graph returns `EIO`.
6. In the 9024-byte profile, validate the complete pin and scan all eight OFDs
   for an active writable reference to the executable inode. Malformed pins and
   active writers are inconsistent internal states and return `EIO`.
7. Apply the profile's 4096-byte capacity policy. An oversized length returns
   `EFBIG`. This is the bounded RAM-file policy, not Linux's general maximum
   file size or resource-limit behavior.
8. Resolve the selected inode. An unchanged size succeeds without consuming an
   epoch. A changed size with an exhausted inode epoch returns `EOVERFLOW`.
9. Zero exactly the interval between old and new sizes, then publish only the
   new size and incremented inode epoch. All prior admission is read only.

The Linux-facing order on valid states follows the pinned Linux 7.3.4
[`fs/open.c`](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/open.c):
`ksys_ftruncate` rejects negative length before acquiring an FD; `do_ftruncate`
rejects a file without write permission before truncation. The source receipt
records the original Git blob and retained file. Actual host comparisons ran
on Linux 6.18.64, which is recorded separately from this source reference.

Malformed graph/pin inputs have no Linux syscall counterpart. Their internal
error order is explicit: negative length, absent FD and read-only permission
retain the earlier outcomes above; a complete graph or pin refusal precedes
the bounded capacity check. An active writer is rejected even for a no-op
resize. Linux cannot normally execute a file while holding a writable reference
to it; this state is deliberately injected only in negative tests. The entry
does not mislabel it as a normal Linux `ftruncate` `ETXTBSY` outcome. The normal
guest's read-only executable FD returns `EINVAL`, while existing openat
continues to reject a writable executable open with `ETXTBSY`.

## Executed host qualification

The final Make campaign passes:

| Campaign | Actual observations |
| --- | ---: |
| Independent byte/object oracle | 2,326 complete request/reply/state comparisons |
| Original staged HIA owners | 648 comparisons through the existing native planning, RAM truncation and canonical publication paths |
| Real Linux raw `ftruncate` | 546 matching calls with file-byte, size and shared-offset checks |
| Protected memory | 35 calls covering exact extents, inaccessible early-refusal state, immutable request, read-only FD/OFD prefix and read-only pin |
| Compiled incorrect HIA | 16 distinct implementations detected after normal return |

The independent model decodes complete bytes and checks the canonical graph;
it does not call the subject's readers or validators. The original HIA owners
provide a separate operational comparison. Linux cases use actual memfds,
separately opened permission modes, O_APPEND and alias descriptors. The host
checks high FD bits, negative-length precedence, both inode identities,
full/empty capacity, zero filling, independent/shared cursors, corrupt graph
and pin combinations, all eight possible writer positions, no-op epochs and
epoch exhaustion. Capacity-specific failures beyond 4096 are explicitly
excluded from Linux-equivalence claims.

Each control has its own compiled source, native object and shared container.
Controls include wrong argument register, full-width FD routing, negative-length
ordering, missing permission/graph/pin/writer checks, missing zero/size/epoch
publication, epoch wrap, no-op epoch consumption, bypassed capacity and illegal
cursor/pin writes. Every object is compiled twice with identical bytes; linked
and loaded `.text` identities are checked.

## Actual raw SYSCALL and file-exec qualification

The final campaign runs **22 PC/Q35 guests**: two normal guests, six explicit
canary/pin/writer refusals, and fourteen runs of seven distinct incorrect HIA
objects. All 22 guests first construct, publish and enter the real executable
through the original production owners. Incorrect objects are selected only
after actual exec.

The two normal guests observe **128 raw captures** and **28 native ftruncate
calls**, of which **26 occur after exec**. The original integer capture and
selected native return frames are checked completely. Every ftruncate call
records the entire 128-byte request, 96-byte reply, 9024-byte state and 4096-byte
user page before and after the actual native object.

The 26-call new program performs shrink/grow, verifies exact sparse zeros,
checks two distinct unchanged OFD cursors, exercises high FD bits and negative
length/invalid-FD precedence, verifies read-only pinned-alpha refusal, and
truncates beta through both ordinary and O_APPEND writable descriptors. It
ends with beta containing one zero byte. The identical **3274-byte static ELF**
also executes on host Linux after 37 checked setup calls and a real `execve`;
its final alpha and beta files match the independent expectation.

Seven guest controls bypass pin validation, bypass the active-writer invariant,
omit zeroing, omit size, omit epoch, retain high FD bits, or bypass write-mode
permission. The observer predicts each incorrect result and complete mutation
independently. A specific user `UD2` at the linked failure/refusal location, or
an exact final-state failure, must accompany the expected discrepancy. An
unrelated exception, timeout or missing stream provides no qualification credit.

The native path is selected by `HEPTAKERNEL_NATIVE_VFS_TRUNCATE_SYSCALLS` in
`arch/x86_64/vfs_guest_open_truncate.inc.S`. Disassembly proves that this block
contains one native owner call and none of the old planner, copy, RAM-truncate,
canonical commit or staged-transaction accesses. Other operations retain their
own paths; the separate open-truncation backend remains linked for them.
Bootstrap, outer dispatch, view transport and independent observation still
contain assembly.

## Retained development failure

The first guest campaign is retained with status **FAIL**. Its normal guests
and the first controls had completed, but the independent predictor of the
full-width-FD defect incorrectly put FD failure ahead of negative length. The
compiled defect retained the original negative-length check and returned the
correct earlier `EINVAL`; the predictor expected `EBADF`. The predictor was
corrected without modifying production HIA. The complete second campaign and
the final parallel Make campaign pass. Their repeated counts describe the same
scope and are not added as new semantic coverage.

All original attempts, generated inputs, native objects, images, traces and
reports are retained in
[`validation/native-vfs-truncate-20261208/`](../validation/native-vfs-truncate-20261208/README.md).
The final manifests include Make and workflow inputs. A workflow definition is
reproduction wiring; these local results do not assert a remote Actions pass.

## Reproduce and remaining scope

```sh
make -j2 test-vfs-truncate-syscalls test-guest-native-vfs-truncate-syscalls \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall \
  QEMU=/absolute/path/to/qemu-launcher \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64 \
  NATIVE_VFS_TRUNCATE_HOST_OUTPUT=build/new-truncate-host \
  NATIVE_VFS_TRUNCATE_GUEST_OUTPUT=build/new-truncate-guest
```

Use new output directories so earlier evidence is preserved. The dedicated
workflow rebuilds the unchanged Core, kernel and raw-capture compiler locks.
This is a single-owner, two-inode RAM profile. It does not implement general
filesystem storage, resource limits/signals, timestamps and privilege-bit
changes, inode seals, append-only inode policy, delegation/leases, concurrent
writers, process-owned descriptor lifetime or x32 compatibility. The complete
ftruncate obligation stays `IN_PROGRESS`; all full Linux gates remain **HOLD**.
