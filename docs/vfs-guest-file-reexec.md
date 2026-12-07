# Cross-inode exec, old executable-pin release and backing reuse

The [qualified native full-register return extension](native-file-reexec-user-return.md)
now executes this three-image sequence through native HIA return construction
and IRET, with complete publication/return records and targeted controls at the
second and third handoff. The evidence below describes the original caller
mode, whose actual user ELF bytes are retained and separately re-executed by
the new campaign.

The real file-backed caller now has a retained `alpha -> beta -> alpha`
campaign with three successful native image publications in one process.
The first loaded program writes the second ELF through a surviving writable
description, closes that writer and execs the second file. The second program
modifies and restores the first file, then execs it again with a new argument.
All code comes from canonical bytes written through actual CPL3 syscalls.

Both exact ELF files execute the same sequence on Linux and exit 0. The
normal guest has 66 real syscalls, including 23 independently checked Linux
prefix calls and 42 calls made by the loaded programs. The successful initial
exec accounts for the remaining call. Existing file/OFD state is neither
reset nor reconstructed between images.

## Observed lifetime transitions

The original native owner and publisher are unchanged. Their already
implemented alternating banks and executable pin are exercised through their
actual caller, including the first reuse of previously used code/data/stack
frames and page tables:

| Successful publication | Canonical exec generation | Executable inode | Code-frame physical address | Pinned inode epoch |
| --- | --- | --- | --- | --- |
| Initial program to alpha | 2 | alpha / 1 | 0x800000 | 1003 |
| Alpha to beta | 3 | beta / 2 | 0x803000 | 2001 |
| Beta back to alpha | 4 | alpha / 1 | 0x800000 | 1005 |

An independent observer reads the actual PDPT, directory and code PTE after
each completed publication. It requires the literal table-bank sequence A,
B, A, the physical code frames above and RX user permissions. It records the
actual generation, executable inode and epoch. At completion, the original
private PMM allocation still has exactly six live frames and no free frames;
the third exec reuses its first bank without allocating another one.

Every loaded image checks fresh BSS and its initial argc/argv before making
syscalls. The last alpha receives `done`, distinguishing it from its earlier
`alpha` launch even though both launches use identical file bytes. It checks
that the final CLOEXEC descriptor was closed, that the independent beta
cursor remains 3, and that a surviving alpha descriptor and a new dup share
their cursor after a seek to 9.

The loaded programs check both sides of executable exclusion. While alpha
runs, a write open of alpha fails with `ETXTBSY`. After beta runs, write and
truncating opens of beta fail, while writing alpha is admitted. After returning
to alpha, its write and truncating opens fail again, while writing beta is
admitted. The final beta write changes its first four bytes to `TAIL`; this
would not succeed if the old beta executable pin were retained.

CLOEXEC removal uses the same canonical staged descriptor/OFD transaction at
each transition. A fresh read-only CLOEXEC descriptor is opened before each
of the two later execs. It disappears only after a successful publication;
surviving independent and aliased descriptions keep their existing identity,
cursor and reference relationships.

## Failed attempts while a published image is live

The test transport can now target fault injection at a specific existing exec
generation. This is an explicit test flag, excluded from the original caller
images. Five cases corrupt materialized stack bytes or the captured CAS/CLOEXEC
stage during the second or third publication:

| Injection | Running image retained on failure | Later outcome |
| --- | --- | --- |
| Second exec: materialized stack byte | First alpha | Retry enters beta, then final alpha |
| Second exec: expected parent CAS value | First alpha | Retry enters beta, then final alpha |
| Third exec: materialized stack byte | Beta | Retry enters final alpha |
| Third exec: expected parent CAS value | Beta | Retry enters final alpha |
| Third exec: captured CLOEXEC generation | Beta | Retry enters final alpha |

Each injected exec returns `EIO`. The old program then reads the pending
CLOEXEC flag and a surviving cursor through real syscalls before retrying.
Its whole 9024-byte canonical state, current code/data/stack and semantic page
mapping remain unchanged. Those variants have 69 syscalls and three final
successful publications each. The directory comparison excludes only
hardware-maintained A/D bits, as in the first-exec campaign.

There are also ordinary failed exec attempts after a native image is running:
alpha attempts to execute beta while beta still has a writable OFD; beta
attempts to execute alpha with a live writer, then closes it and observes
`ENOEXEC` for the deliberately damaged ELF header. Beta restores the header,
closes the writer and successfully enters alpha. These failures retain the
current image and executable pin.

## Independent controls and byte binding

Eight guest images bind 39 complete native objects each. All **16 PC/Q35
executions** have their exact required outcome: twelve successful completions
and four rejected mutations. The two separately compiled native mutations are:

- Retain the old executable inode/epoch after the first successful exec. The
  second image actually enters, its write-exclusion check fails at syscall
  42, and its exact CPL3 UD2 instruction is observed. The hardware observer
  records the wrongly retained alpha pin without supplying policy decisions.
- Freeze the prepared exec generation at 2. The second launch selects an
  already live bank; the publisher refuses the invalid table geometry and
  the independent pre-return snapshot detects the mutation's destruction of
  the old image. It is rejected at syscall 37 after only one publication.

The second case intentionally models a broken native implementation. Its
failed preservation is a required negative-control rejection, not a supported
kernel failure behavior. No timeout or generic crash counts as a successful
control. Positive images use the unchanged native HIA source and require all
failure-preservation checks to pass.

The two ELF files use one reusable syscall instruction each. The program's
expected result and continuation drive each real call, while the kernel
observes every privilege transition and its exact return RIP. The call count
is an execution count, not a claim that each call uses a distinct instruction.
The earlier first-exec campaign retains its complete preserved-GPR checks;
this extension focuses on repeated image and FD/OFD lifetimes.

All nine original first-exec images are byte-identical after the new
test-only hooks are added. The retained byte-comparison report links those
images to their previous 18 executed cases. This comparison does not claim
another 18 QEMU runs.

## Reproduction and remaining scope

The reports, Linux prefix history, both normal ELF files, complete serial logs,
CPU traces, compiler identities and source hashes are retained under
`validation/native-guest-file-reexec-20261205/`. Run:

```sh
make HEPTA_COMPILER=/path/to/core/native-compiler \
     HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
     QEMU=qemu-system-x86_64 test-guest-file-reexec
```

This qualifies three successful execs, including a complete A/B/A reuse
cycle, under the existing exclusive single-CPU owner contract. It does not
claim arbitrary repetition, process teardown, SMP lifetime protection or
reclamation of the original huge user mapping's physical frames. The
two-file/eight-FD/4096-byte-inode limits, one argument, empty environment and
static two-segment ELF profile remain unchanged. Bootstrap, syscall transport
and independent observers remain explicit assembly in this campaign; syscall
60 is still the fixture's terminal observer. Full Linux acceptance remains
`HOLD`.
