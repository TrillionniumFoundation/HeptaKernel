# Bounded CPL3 PIT address-space switching (HOLD)

`make test-guest-pit-cr3` runs the locked native HIA PIT selection and
CPL3 return path with two actual four-level roots. Both QEMU PC and Q35
use one CPU with PCID disabled. The target is a static fixture, not a
general scheduler or an arbitrary-input root loader.

The fixture copies the original root, PDPT and PD into separate aligned
supervisor pages. B shares kernel and user RX mappings with A, but its
user RW/NX leaf at virtual 0x600000 maps a separate physical 2 MiB region.
The original HIA E820 and reservation gates first validate this additional
physical backing against firmware and the live bootstrap reservations.
Native HIA then commits B's leaf. The remaining copied supervisor
identity alias to the physical backing is never user-accessible.

Each root candidate reaches the existing native HIA CR3 gate with live
CR0, CR4 and EFER and with the previously sampled CPUID width. The
assembly fixture performs and reads back the privileged CR3 load. The
HIA dispatcher chooses B on the first live IRQ0 and A on the second.
B's user instructions write a marker to the same virtual address that
remains untouched in A. A's completion checks the marker is absent
through A and present through the supervisor alias, and it verifies the
restored stack and saved continuation. QEMU's own interrupt trace
independently checks distinct CR3 values on the two CPL3 IRQ0 frames and
the restored A root at the completion trap.

Three separately built controls must refuse: omitted B CR3 load, B
with the same user leaf as A despite separate root pages, and a malformed
B candidate rejected by HIA before a hardware CR3 write. The existing
same-root guest test is unchanged.

This does not provision arbitrary processes or prove isolation of
arbitrary mappings, global/SMP invalidation, generalized asynchronous
preemption, or Linux acceptance. No compatibility gate is promoted.

## Distinct executable backing

`make test-guest-pit-cr3-rx` additionally admits one fixed private
firmware-backed 2 MiB user RX leaf for B through the same native HIA E820,
reservation and PDE gates. The supervisor initializes the fixture bytes
before enabling the user mapping; A and B both execute a helper at the
same virtual address. Their executable pages differ only in the helper's
immediate, while user stacks and data still use the prior private RW/NX
leaves. The timer observer saves and verifies distinct executed R13 tags
on the A and B IRQ0 frames. After resuming, A clears R13 and calls the
helper again, and the final CPL3 completion frame must carry A's tag.
Separate QEMU traces independently bind all three executed tags and
the distinct roots.

Two separately built controls retain the same real root switch and B's
private data path, but either keep A's executable leaf in B's page tree
or provision B's own executable leaf with A's helper bytes. Both must
reach B's real timer interrupt with A's tag and refuse there. This
distinguishes a real instruction-fetch result from simply allocating a
second root or page. The earlier data-only guest still builds without
the RX fixture. Neither target enables PCID: QEMU 10.0.13 TCG does not
advertise it here. This does not claim generalized process-image
loading or any new Linux acceptance coverage.

## Same numeric descriptor in separate runnable contexts

`make test-guest-pit-cr3-fd` adds a distinct bounded image on PC/Q35. The
actual CPL3 A and B contexts share executable bytes but have different
active CR3 roots and saved stacks. A submits descriptor 0 before the first
PIT interrupt; B submits descriptor 0 after the switch; A reads descriptor
0 again after its saved frame is restored. A fixed #UD/IRETQ fixture
interface carries the request. This is not the Linux SYSCALL ABI.

The kernel selects a separate table and RAM description for the validated
root and scheduled context, then calls the pinned native HIA route/read
subjects. The users independently check the returned bytes `a`, `y`,
`b`. The kernel checks A's cursor advanced from 0 to 2 and B's from 1
to 2. QEMU traces independently check submitted FD 0, the user trap sites,
the two distinct roots, and the returned register values at both hardware
interrupts and A's terminal trap. The same-table control reaches B but
routes to the wrong object. The same-backing control reaches B with the
right table, but B receives A's second byte and rejects it itself.

This builds on the one-CPU fixture only. It adds no clone, process lifecycle,
general syscall, shared-open-description semantics, or SMP ownership claim,
and no Linux compatibility gate changes.

## Bounded hardware SYSCALL variant

`make test-guest-pit-cr3-fd-syscall` runs separate images on PC and Q35.
Each of the same three read sites uses the CPU's `SYSCALL` instruction
rather than `UD2`. The opt-in bridge configures STAR, LSTAR, FMASK and EFER,
saves the untouched user RSP before switching to the fixed supervisor stack,
and checks that the expected hardware entry flag mask took effect. The same
native HIA return-frame gate as the original syscall roundtrip validates
hardware RCX and R11 and the saved RSP against the declared continuation,
flags and task stack. The common FD path checks the live CR3 and phase before
native descriptor routing and read, then returns through an IRETQ frame with
known selectors. It does not use SYSRETQ.

The native FD objects and cursors still yield `a → y → b` across two PIT
handoffs and both original ownership controls still fail as expected. The
observer checks exact SYSCALL bytes and continuation symbols, then checks the
returned values and live roots independently in the IRQ0 and final observer
trace; no read-site #UD is accepted in this variant. The terminal #UD remains
an observer marker. The old read-site #UD fixture remains separate.

This intentionally limited call takes the single fixed fd in RDI and returns
one byte in R13. The supervisor stack and scratch are bounded to one CPU and
known task states. It does not provide a Linux syscall-number dispatcher,
user-buffer copy semantics, general process table, nested syscall handling, or
a production SMP entry path. No whole-target acceptance obligation changes.

## Bounded read register ABI

The opt-in `make test-guest-pit-cr3-fd-read-abi` fixture dispatches x86-64
syscall number 0 using RDI (FD), RSI (buffer), and RDX (length). With FD 0 and
length 1 it copies the native HIA result to the one admitted byte in each
task's private user RW/NX page and returns count 1 in RAX. The two tasks use
the same virtual address under different verified roots. Each task verifies
the actual userspace byte, count, and adjacent canary bytes. Auxiliary A
calls verify `-ENOSYS` for an unsupported number, zero for a zero-byte read,
`-EBADF` for an unopened FD, and `-EFAULT` for an address outside the
fixture's exact byte policy, without changing the buffer. The native
backing cursor checks also exclude extra consumed bytes. The independent
observer verifies all seven exact SYSCALL sites and continuations and the
IRQ/terminal progression; the shared table/backing controls still fail.

This fixed-address fixture is not a general `copy_to_user` implementation:
even a neighboring valid user address is rejected by design. The syscall
stack, scratch, entry sites, descriptors, counts and tasks remain narrowly
bounded. This is not full Linux read behavior, ABI coverage, or SMP safety.

## Native bounded read admission

The separate opt-in `make test-guest-pit-cr3-fd-native-admit` image replaces
the fixture's assembly syscall-number, descriptor, length and exact-buffer
admission branches with one linked HIA function, `guest_read_admit`.
The function returns 1 only for an admitted one-byte request; its other
returns are terminal fixture results, including zero-length success
and `-EINVAL` for a nonzero length other than one. The live CR3 and
hardware return-frame checks remain before admission. No backing cursor
is advanced by a rejected or zero-length request.

The independent host oracle exercises 8,192 calls, including all six
return classes and unsigned boundary values. It compares the raw and
linked native text and detects a separately compiled invalid-length
mutation. In the PC and Q35 images a new CPL3 call requests length two,
checks the real returned `-EINVAL`, and checks that the data/canaries
remain unchanged. A separately compiled mutation returns zero instead:
the independent CPL3 observer detects the wrong return value before
the first successful read. The linked call target and eight actual
SYSCALL sites are checked by instruction bytes and symbols. The original
three read results across PIT switches and shared-table/backing controls
remain. All five earlier guest image manifests are compared against the
exact parent.

Development evidence retains the initial link failure (missing renamed
native entry symbol); after correcting the link, six preliminary boots
passed. The final version adds the two real mutation boots and host
oracle. None of these tests qualifies the general Linux read ABI, arbitrary
user-buffer ranges, multi-byte copies, or concurrent SMP entry.


## Native bounded read copy

The opt-in native-copy target moves the single admitted byte publication
from the assembly bridge into a native HIA buffer operation, retaining
the live-root, return-frame, descriptor and admission checks. The locked
compiler requires the legacy three-buffer entry (readbuf, mutbuf, mutbuf)
and emits symbol f0; the third buffer has length zero and is unused.
The original two-buffer explicit-export candidate and the two intermediate
rejected shapes returned compiler exit 2; the failure logs are retained
in the isolated development directory. The original compiler is unchanged.

The independent host oracle checks all 256 byte values across 24 length
pairs (6,144 calls), source immutability, destination and scratch canaries,
and the distinct compiled zero-byte mutation. PC and Q35 each exercise
the three real CPL3 read results 97,121,98 across A/B/A, both shared-resource
negative controls and the compiled zero-byte mutation (observed 0).
All 40 inherited guest boots and six parent image manifests remain
unchanged; eight new boots pass locally. This is a fixed one-byte
publication only, not general copy_to_user, cross-page fault recovery,
a general read syscall implementation, or SMP qualification.
The original full acceptance remains HOLD.

### Native checked one-byte reply publication (experimental, HOLD)

The separate checked-copy subject requires reply extent 33 and output extent 1,
then checks the entire little-endian 64-bit status and amount fields (0 and 1)
before loading the payload byte. The native routine neither consumes arbitrary
user pointers nor validates a page walk; the existing live CR3, fixed mapping,
return frame, syscall admission, and descriptor routing remain in force.
The new guest target delegates the count-field check to native HIA while keeping
the original native read's status return check. The old images retain their
original code.

The host oracle executes 6,144 shape/payload cases, 4,096 single-header-byte
cases and two compiled guard-bypass calls, preserving adjacent canaries and
source bytes. On PC and Q35, the positive and shared-resource controls remain,
and a real successful native read followed by count=2 or high status byte=1
is rejected before publishing to the private user byte. The same bad-count
boot observer linked against a separately compiled guard-bypass object detects
the actual byte write and reports a distinct marker. It checks unchanged
neighbor bytes, the already-advanced A cursor, unchanged B cursor and the
injected reply field; no rollback of the committed read is claimed. The
independent QEMU trace requires no CPL3 IRQ/completion after either refusal
or observed bypass. This is a fixed single-byte UP qualification, not a
general Linux read ABI, fault-recoverable copy_to_user, or general SMP safety.
The original 17 gates, 422 syscall obligations and production lock are unchanged.

### Opt-in native read transition check (HOLD)

The fixed one-byte read publication path can additionally compare a supervisor-owned
48-byte snapshot of the pre/post native file position, generation and size with the
33-byte reply. The native subject requires a non-EOF bounded old position, unchanged
size, exactly one position and generation increment without generation wrap, and
reply metadata equal to the observed post-state, before checking the complete
status/count header and publishing a byte. The snapshot is captured from the actual
file, not from reply metadata. The old checked-copy variant is unchanged.

Run `make test-guest-pit-cr3-fd-transition-copy HEPTA_COMPILER=/path/to/native-compiler`.
The PC/Q35 controls independently corrupt reply position, reply generation, live
size and live cursor; a separately compiled transition-bypass subject uses the same
bad-position observer and must actually publish the byte. The observer checks the
native commit, other file, destination canaries and absence of subsequent user
completion. The fixed UP supervisor snapshot is trusted; this does not implement
rollback, concurrent writer exclusion, generic user copy, arbitrary buffers, or a
general Linux read ABI. All 17 gates and 422 original syscall obligations remain HOLD.
