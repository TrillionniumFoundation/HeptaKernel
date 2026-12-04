# Native descriptor lifecycle across a distinct CPL3 ELF entry

This fixture composes the native HIA descriptor operations through actual x86-64
`SYSCALL`/`SYSRETQ` entry and observes descriptor inheritance after a controlled
transition to a second, separately linked ELF64 user image. It extends the tested
guest path from fcntl and legacy close to coordinated `close`, `dup2`, `dup3`, and
the native close-on-exec sweep. The original fcntl guest remains unchanged.

The positive image executes 36 real CPL3 syscall instructions: 25 in image A,
including the private transition request, and 11 in image B. The independent
Linux oracle executes the corresponding 35 standard calls and performs a real
subprocess exec at the transition point. Both PC and Q35 QEMU machines must
complete at image B's actual CPL3 `UD2`, with the expected descriptor state,
generation tags, user registers, stack, file contents, and shared file cursors.

## Implementation and boundary

The following existing HIA programs provide the native operations. Their source
is compiled directly by the pinned native compiler; the fixture contains no
source generator or Python implementation standing in for these calls.

| Native HIA program | Role in the running guest |
| --- | --- |
| `vfs_fd_fcntl.hepta` | Coordinated descriptor flags and lowest-free duplication |
| `vfs_fd_table_ops.hepta` | Close, same-fd dup2, occupied replacement, dup3 and errno precedence |
| `vfs_fd_exec_close.hepta` | Full preflight, CLOEXEC closure, generation updates and release records |
| `vfs_fd_route.hepta` | Resolve each live descriptor to its object ID |
| `vfs_ram_file.hepta` | Read file bytes and advance the shared object cursor |
| `x86_guest_read_admit.hepta` | Admit the fixed user destination and one-byte read profile |
| `x86_guest_read_checked_copy.hepta` | Validate the native read receipt and copy its admitted byte |
| `elf64_load_segments.hepta` | Admit the embedded second ELF's load layout |
| `elf64_page_plan.hepta` | Derive each second-image page's materialization plan |
| `elf64_page_fill.hepta` | Copy the actual ELF file bytes and zero each page tail |

Nineteen original native boot/admission objects are linked alongside these ten
subjects, for 29 native objects per image. The build compiles every object twice
with an empty `PATH`, rejects undefined symbols, and binds the complete native
text bytes through symbol renaming, final linking, and Multiboot wrapping.

`arch/x86_64/vfs_guest_fd_exec.inc.S` is an explicitly non-HIA privilege adapter
and independent observer. It exchanges the user stack pointer with supervisor
storage before touching the user stack, captures all user GPRs, and invokes the
existing native stack and return-frame admission functions. The user observers
are GNU assembly. They check every Linux-preserved GPR, every supplied argument
register, the returned value, RSP, and the user stack canary after each returning
syscall. RAX, RCX, and R11 remain the documented syscall clobbers.

The first user code is copied to `0x400000`. Image B is an actual static ELF64
from `tests/fixtures/guest_fd_exec_b.S` and its linker script, with entry
`0x410000`, one RX PT_LOAD, and two materialized pages. Before the initial user
mapping is installed, the HIA ELF and page programs materialize B while the
physical arena is still supervisor writable. The adapter independently compares
every physical file byte and the complete zero tail against the embedded ELF.
The existing native mapping path then admits the user RX code window.

The transition request uses **test-only opcode `0x7ff0`**, with arguments
`(0x410000, embedded_elf_size, 0)`. It is not Linux syscall 59. The adapter checks
these fixed arguments and the entire expected pre-transition table, admits B's
SYSRET target, invokes the native CLOEXEC sweep, verifies every release record
and every table byte, and repeats the sweep to verify idempotence. Only then does
it replace the saved return RIP with B's admitted entry and return the fixture
entry cookie `0x4242`. Resuming A's old continuation is a detected failure.

This is a controlled transition to a distinct ELF entry. Both images remain in
the existing RX window; the fixture does not unmap the old image. Image selection,
privilege coordination, and the fixed OFD-to-object mapping are assembly fixture
responsibilities. There is no pathname lookup, general execve implementation,
dynamic executable loading, argv/envp stack construction, transactional loader
rollback, concurrent process ownership, SMP synchronization, or OFD reclamation
claim. The sweep's release records are verified for a caller's later release;
verifying them does not implement reference-count reclamation.

## Descriptor and data history

The guest uses the existing four-descriptor ABI: 128 bytes of descriptor rows,
then 64 bytes of generation-bound flag sidecars. The initial live descriptors
are fd 0 → object 101 with CLOEXEC and fd 3 → object 202 without CLOEXEC. Object
101 contains `abc`; object 202 contains `UV`. Their cursors start at zero.

Image A exercises raw high-half fd values, dup2 flag independence, same-fd dup2,
dup3 same-fd and invalid-flag precedence, invalid source and target descriptors,
occupied destination replacement, coordinated close, lowest-free CLOEXEC
duplication, and numeric fd reuse. Reads through aliases consume `a`, `U`, and
`b`, leaving the two shared cursors at 2 and 1. A successful close is also
checked immediately against the descriptor row, fresh sidecar tag, cleared
flags, and returned generation.

The exact table at the transition is:

| fd | Generation | Object | FD_CLOEXEC | Sweep result |
| --- | ---: | ---: | ---: | --- |
| 0 | 7 | 101 | 1 | Closed, new generation 8 |
| 1 | 25 | 202 | 1 | Closed, new generation 26 |
| 2 | 33 | 101 | 0 | Preserved byte for byte |
| 3 | 40 | 202 | 0 | Preserved byte for byte |

The native output is the header `(status=0, errno=0, count=2)` followed by records
`(fd=0, object=101, generation=8)` and `(fd=1, object=202, generation=26)`.
The independent observer compares the entire output and table. A second sweep
with only the 24-byte header capacity must succeed with zero releases and no
table change.

Image B first verifies that fd 0 and 1 return EBADF and fd 2 and 3 retain clear
descriptor flags. It reads `c` through fd 2 and `V` through fd 3, proving that
the surviving aliases still identify the correct shared objects and preserve
their pre-transition cursors. It then duplicates fd 2 into fd 0, reads EOF
without modifying the user destination, closes fd 2 through native tableops,
and verifies EBADF. The final descriptor generations are 9, 26, 34, and 40.
Only fd 0 and 3 remain live; both flags are clear. The two OFD cursors are 3 and 2.

Every one-byte read passes the actual descriptor through native routing before
the fixed-profile native admission call. The admission helper uses normalized
fd 0 only after descriptor validation, because its existing ABI is a fixed
single-slot profile. It admits destination `0x600019` and count 1. The native
checked-copy function receives the native RAM-file reply and exactly one byte of
destination capacity. The user checks the copied byte and three adjacent guard
bytes. EOF skips the copy and must preserve all four destination bytes.

## Independent Linux observation

The Linux observer runs on x86-64 and uses libc's raw `syscall` entry for the
standard operations, including high-half fd values and extra ignored arguments.
It first proves descriptors 32..35 are unused, then owns those slots for this
history. It temporarily sets the soft fd limit to 36 so guest fd 4 maps to an
out-of-range Linux descriptor and lowest-free duplication is bounded identically.
The previous limit is restored and the owned descriptors are closed in `finally`.

After the 24 image-A standard calls, Linux has flags `[1, 1, 0, 0]` and shared
cursors `[2, 1]`. The observer starts a different Python process using an actual
exec with `close_fds=False`; it supplies no simulated CLOEXEC closes. That child
checks the two closed descriptors and the two surviving descriptors before any
reuse, then runs image B's 11-operation semantic history. It verifies the shared
cursors `[3, 2]`, and the original process observes those same advanced OFD
cursors while retaining its own unchanged descriptor flags. This separates the
child's exec-time descriptor-table change from the shared OFD state.

The Linux side is an independent syscall/exec oracle, not execution of the
guest ELF under Linux. The private guest opcode has no claimed Linux syscall
counterpart. Guest register and privilege behavior is established by the actual
QEMU runs and user assertions.

## Negative controls and refusal observations

The build produces the positive image plus twelve controls. Native semantic
mutations are compiled to distinct machine code and linked in place of the
corresponding subject. Adapter faults are explicit test defines. Each control
must exit through its expected failure path, after the exact number of admitted
frames; a timeout, unexpected fault, or success marker is not accepted.

| Case | Fault or injected condition | Expected independent observation |
| --- | --- | --- |
| `dup3-cloexec` | Native dup3 drops CLOEXEC | User GETFD mismatch after 10 frames |
| `close-flags` | Native close leaves the sidecar flag set | Immediate table readback failure after 16 frames |
| `skip-close` | Native sweep skips selected descriptor stores | Release/table mismatch after 25 frames |
| `wrong-release` | Native sweep reports fd index as object ID | Exact release-list mismatch after 25 frames |
| `copy-noop` | Native checked copy omits the destination store | Actual user byte mismatch after 11 frames |
| `fill-noop` | ELF page fill acknowledges without materializing | Physical ELF byte mismatch before CPL3 entry |
| `omit-sweep` | Adapter never calls native sweep | Release/table mismatch after 25 frames |
| `return-old` | Adapter resumes image A after the sweep | Actual CPL3 failure at A's UD2 after 25 frames |
| `late-tag` | Final live row has a stale sidecar tag | Native refusal with the entire table unchanged |
| `short-reply` | Two-release output has only 71 bytes | Native refusal with the entire table unchanged |
| `wrong-survivor` | Surviving fd 2 is redirected to object 202 | Image B's actual alias read fails after 30 frames |
| `omit-r12-restore` | Adapter omits saved R12 restoration | Actual user GPR assertion fails after the first frame |

The late-tag control restores only its deliberately injected tag before
comparing the complete table to the original pre-sweep state. The short-output
control also verifies the untouched reply sentinel. These controls demonstrate
native all-or-nothing refusal in the guest without claiming a complete exec
rollback facility.

## Reproduction and evidence

From the repository root, with the compiler from `compatibility/hia-toolchain-lock.json`:

```sh
python3 -I -S -B tests/build_guest_fd_exec.py /path/to/native-compiler
python3 -I -S -B tests/test_guest_fd_exec.py /path/to/qemu-system-x86_64
```

The builder writes `build/guest-fd-exec-build-report.json`, the actual second ELF,
and thirteen native-bound Multiboot images. The test records the 35-call Linux
history and genuine exec result in `build/guest-fd-exec-linux-oracle.json`; it
writes all 26 PC/Q35 serial logs and interrupt traces plus
`build/guest-fd-exec-report.json`.

Tests reject stale source, object, linker, adapter, user-image, or wrapped-image
hashes. They recheck complete native text identity, each actual SYSCALL opcode
and return site, exact marker order, exact frame counts, and the actual CPL3
interrupt-vector/CS/RIP tuple. Positive runs require debug exit 45 and B's
success UD2. Controls require debug exit 35 at their exact failure or refusal
point. Full Linux acceptance remains HOLD.
