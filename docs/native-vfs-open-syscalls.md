# Native one-call openat ownership

`src/x86_vfs_open_syscalls.hepta` moves the existing bounded openat
coordination into one ordinary Core HIA call. HIA decodes the actual saved
registers, captures the bounded pathname, validates the dynamic namespace and
canonical graph, selects the error, allocates a fresh FD/OFD, enforces the
optional executable-inode pin, performs O_TRUNC, and publishes the result.

The two isolated guest fixtures compose this entry with the qualified native
raw SYSCALL terminal, saved-frame adapter, scalar calls and dup/close owner.
The exec fixture additionally uses the actual selected-frame file
exec/reexec pipeline and its F_SETFD owner. The live shared arch sources are
unchanged. `full_linux_acceptance` remains `HOLD`; this is a bounded existing-file
operation, not a general Linux namespace or faultable user-pointer facility.

## ABI and borrowing

The first function is exported by the locked Core compiler as `f0`. It accepts
three disjoint pointer/length views and returns a `u32`:

| View | Exact length | Ownership and contents |
| --- | ---: | --- |
| `q` | 224 | Immutable saved128 followed by the original dynamic namespace96 |
| `user` | 4096 | Admitted user page at virtual address `0x600000`; passed as `mutbuf`, read only by this owner |
| `state` | 8992 or 9024 | Exclusive canonical FD/sidecar/OFD/inode graph; the longer form includes the executable pin |

The 128-byte register order is `rax, rbx, rbp, rdi, rsi, rdx, r8, r9, r10,
r12, r13, r14, r15, rcx, r11, rsp`. The namespace contains the original two
48-byte rows: inode, byte length, and a fully validated 32-byte padded name.
It remains dynamic: names, lengths, inode aliases, all padding and duplicate
names are checked on every applicable call. The HIA entry does not hard-code
`alpha` or `beta`.

The full-width syscall number must equal 257. RDI is interpreted as the low
32-bit dirfd, RSI is the full-width pathname pointer, and RDX is the low
32-bit flags word. R10/mode and unrelated registers do not affect opening an
existing inode. A valid result is FD 0–7 or the two's-complement `u32` encoding
of a negative errno. The ABI bridge sign-extends EAX into the saved syscall
result; it does not interpret an HIA status or select an errno.

A wrong view length returns `-EIO` before reading any payload. Correctly shaped
unsupported syscall numbers read only the syscall-number word and return
`-ENOSYS`, without reading namespace, user or canonical payloads. The 8992-byte
shape never reads a pin beyond its end. The caller must provide these exact,
nonoverlapping resident views and exclusive ownership while the call runs.
No temporary normalized request, reply, inode image or canonical transaction
is borrowed from the state tail. The only extra packet is the explicit
immutable 224-byte transport allocation.

## Preserved admission and error order

The implementation follows the existing staged path and canonical owner in
this order:

1. Check all view lengths and the full syscall number.
2. Capture the pathname from the admitted page, retaining a possible name
   error. The scan is bounded to 64 bytes; a successful name has 1–63 bytes.
3. Validate the complete canonical FD/sidecar/OFD graph and both inodes.
4. Select the lowest free FD and lowest free OFD, then validate both selected
   generations. Full capacity returns `-EMFILE`; exhausted generations return
   `-EOVERFLOW`, before a retained pathname error is consumed.
5. Consume the captured name error, then validate the entire dynamic
   namespace, including both rows and all name padding.
6. Decode flags/access mode, validate the bounded component/dirfd syntax and
   resolve the inode. The supported flags are the access mode, O_APPEND,
   O_TRUNC and O_CLOEXEC. Access mode 3 yields `-EINVAL`; other flags yield
   `-EOPNOTSUPP`. One leading slash ignores dirfd; a relative component
   requires low-32-bit AT_FDCWD.
7. For the 9024-byte form only, validate the original pin magic, nonzero exec
   generation, inode 0–2 and exact active inode generation. An invalid pin
   yields `-EIO`. Opening the active inode with `flags & 515` set yields
   `-ETXTBSY`, including read-only O_TRUNC.
8. Before any store, admit O_TRUNC's inode generation. Empty inodes do not
   increment their generation. Nonempty inodes require room to increment.
9. In the same native call, publish the fresh FD/sidecar/OFD and, if needed,
   clear exactly the old logical inode bytes, set its size to zero and advance
   its generation. The inode's unowned tail, old OFD cursors, other descriptors
   and the executable pin remain unchanged.

The pin validator is the original pin-validity contract. It does not add an
unrelated active-writer graph rule. FD and OFD generation exhaustion is this
bounded owner's admission rule; it is not presented as a Linux generation
API. Publication is atomic under the single-owner, resident-view contract;
this increment does not provide SMP synchronization or rollback after an
arbitrary machine fault during a store.

## Source closure and compiler capacity

The mechanically checked adapter suffix retains 15 original canonical helper
bodies with private function names. Three additional helpers retain the
original namespace, component and executable-pin validation bodies with
explicit view/offset adapters. `tests/vfs_open_syscall_support.py` reconstructs
and compares that suffix byte for byte, rather than silently copying a newer
owner revision.

The closure has 26 functions, 124 blocks and 694 operation/terminator lines
in 47,878 source bytes. It remains below the locked compiler's 128-function,
1,536-block, 8,192-operation and 1 MiB source limits. The native text is 35,050
bytes, SHA-256 `cd84c0c74291546f868fee4380e5fb81aabcb2f685b6c4029cb74d2202aec6c2`.
The source SHA-256 is
`fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635`.

## Actual guest boundary

`tests/fixtures/vfs_native_open_syscalls.inc.S` contains the remaining
non-HIA ABI transport: copy saved128 and namespace96 into aligned BSS224,
pass three views, call the native entry once, sign-extend EAX, and return to
the existing dispatcher. Independent observation code emits the exact packet,
whole user page and whole canonical state before/after the call, plus its
phase and result. Real linked spans prove these allocations do not alias the
capture frame, GS descriptor, canonical state, saved registers or kernel
stack. These copies, observation loops and the outer dispatcher remain
assembly; the change does not claim a completely HIA syscall bridge.

The isolated derivation conditionally removes the old open branch, the old
metadata coordinator and its O_TRUNC coordinator. Disabling the new macro
preserves all six old profiles' normalized preprocessor output byte for byte.
The six ordinary guest links omit the standalone path, install, flags,
dup and close exports. The exec links also omit install/dup/close/flags;
the old path export remains for execve's own pathname resolution. The actual
openat branch contains one native HIA call and no old owner/path/gate fallback.

The old raw-capture/file-exec rejection guard is retained and tested as a
negative compile. The independent raw-exec fixture is the already qualified
selected160-frame composition, with its exact literal derivation recorded.
New openat does not replace its exec publication, page tables or return-frame
constructor. Each successful new ELF still supplies full GPR/RIP/RSP/flags
startup evidence and executes later real SYSCALL instructions. GS selector
snapshots are reported separately from measured GS-base MSRs and the restored
GS descriptor/kernel-stack evidence.

## Validation

The retained final reports and complete original artifacts are under
`validation/native-vfs-open-syscalls-20261207/`. The three Make targets run
independent output directories and record source, compiler, observer and
execution-tool identities before/after execution.

The host qualifier performs 6,045 native comparisons with the original
compiled path, staged canonical owner, FD install, RAM truncate and kernel
exec gate. Cases cover every FD occupancy pattern, shared and independent
OFDs, both inodes, both state shapes and active pins; complete namespace
corruptions and aliases; error precedence; sizes, generations and untouched
inode tails. Every returned state and user byte is compared. An additional
64 protected-memory calls test both buffer ends, readonly requests/users,
readonly refused states and inode/pin tails, inaccessible optional pins,
wrong shapes and unknown-number reads limited to word zero.

Sixteen independently compiled semantic mutations must produce a concrete
result or state mismatch. They include skipped canonical/namespace/pin
validation, bypassed ETXTBSY, wrong register/width, changed error order,
missing truncation/zeroing/publication and exhausted-generation acceptance.
They return normally; a crash is not accepted as the semantic detection.

The real Linux worker compares 138 native openat calls within 384 raw syscall
operations, using private FDs 64–71 and a finite RLIMIT. It observes real file
contents, positions, status/access flags, CLOEXEC, lowest allocation and full
capacity. Nine executable-pin probes use a private writable ELF copy running
as an actual process. Three host-kernel pathname-first/full-FD differences
are retained explicitly, not counted as matching Linux results. Generation
exhaustion and unsupported bounded-namespace behavior are kept separate from
the Linux oracle.

The ordinary guest campaign runs all six real workloads on PC and Q35: 12
positive VMs, 918 raw captures/returns and 150 native openat calls. Every
openat's complete 8992-byte state is compared with an independent Python
object model, and every packet is reconstructed from its actual captured
register frame. Six compiled controls run on both machines, producing 12
precisely observed wrong-result/state detections.

The exec campaign runs 20 positive VMs across normal execution and actual
materialization/CAS/CLOEXEC-stage refusal-and-retry cases. It observes 1,292
raw captures, 1,272 selected returns, 20 terminal exits, 44 successful exec
publications and 300 native openat calls. All 300 calls compare complete
9024-byte states, immutable namespace packets, user pages and pin bytes;
76 actual opens of active executable inodes return ETXTBSY. The repeated
alpha→beta→alpha execution verifies pin changes and released old-inode access
across real publication. F_SETFD and dup aliases remain in this actual chain;
canonical F_DUPFD and the separately developed IO owner are not composed
into these new fixtures.

The initial Linux development probe attempted to use the executor's own
executable and received EACCES before the intended ETXTBSY check. Its failure,
stderr and original observer source are retained without qualification credit.
The corrected private writable ELF probe changes no production HIA bytes.

## Reproduction

After qualifying the locked Core, kernel and syscall-capture compilers, run:

```sh
make test-vfs-open-syscalls \
  test-guest-native-vfs-open-syscalls test-guest-native-vfs-open-exec \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall-compiler \
  QEMU=/absolute/path/to/qemu-launcher \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64 \
  NATIVE_VFS_OPEN_HOST_OUTPUT=build/native-vfs-open-host-fresh \
  NATIVE_VFS_OPEN_GUEST_OUTPUT=build/native-vfs-open-guest-fresh \
  NATIVE_VFS_OPEN_EXEC_OUTPUT=build/native-vfs-open-exec-fresh
```

Outputs must not already exist. The QEMU launcher can supply private runtime
libraries; `QEMU_BINARY` binds the actual emulator executable independently.
The Make targets create `build` on a fresh checkout. All guest mutations and
fixture derivations occur in copied workspaces, leaving the shared arch
sources untouched.
