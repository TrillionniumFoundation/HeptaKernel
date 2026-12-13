# Independent Linux reference for shared file flags

## Result and scope

The accepted campaign runs **604 fixtures** on the development Linux host and
on the pinned Linux **7.3.4** kernel in both PC and Q35 guests. Each fixture
contains one tested `F_SETFL` and one tested `read`, `write`, `pread64` or
`pwrite64`: **1,208 tested calls per execution**, comprising **1,208 host calls
and 2,416 pinned-kernel calls**. All three campaigns pass, and their selected
behavioral projections agree. Setup and observation syscalls are additional
and are excluded from these tested-call totals.

This reference executes Linux, with **zero HIA calls and zero HeptaKernel
boots**. It establishes an independent comparison target for the shared-OFD
flag implementation. It does not qualify HIA O_NONBLOCK support, general
nonblocking devices, readiness, asynchronous I/O, or full Linux acceptance.
The complete-kernel acceptance remains **HOLD**.

The [numeric and hash checkpoint](../validation/ofd-flags-linux-reference/summary.json)
binds the frozen source files, compiler and emulator identities, exact input,
raw observation digests and the full private report digest. The C collector
accepts raw fixture inputs without expected results. Expected behavior is
computed and compared by the separate Python observer after execution.

## Fixture coverage

| Group | Fixtures per execution | Purpose |
| --- | ---: | --- |
| Flag and access-mode matrix | 192 | Four initial and four requested flag combinations, three access modes and four I/O operations |
| High-word truncation | 144 | Independent high words in the descriptor, command and F_SETFL argument |
| Invalid or closed target | 128 | EBADF at F_SETFL while a surviving duplicate retains its shared open-file description |
| Ignored setter bits | 128 | Access-mode, O_TRUNC, O_LARGEFILE and O_CLOEXEC argument bits do not become mutable OFD status bits |
| Cursor and EOF boundaries | 12 | Sequential and positional I/O with cursors at zero, one byte before EOF and EOF |
| **Total** | **604** | **1,208 tested syscalls per execution** |

The four OFD flag combinations are `0`, `O_APPEND`, `O_NONBLOCK`, and both.
The observations distinguish status flags shared by duplicates from the
independent `FD_CLOEXEC` descriptor flags. Each fixture observes both file
descriptors before F_SETFL, after F_SETFL and after I/O. It records both
F_GETFL results, both F_GETFD results, the shared cursor and an independent
control descriptor's cursor in all three phases.

The I/O oracle checks all 256 buffer bytes and the entire resulting file.
O_NONBLOCK by itself does not cause append placement. O_APPEND causes the
selected Linux pwrite64 cases to write at EOF while leaving the shared cursor
unchanged; the reference records this Linux behavior rather than assuming
positional writes always ignore O_APPEND. Sequential reads include one
one-byte short read and one zero-byte EOF read per campaign. Access-mode
refusals return EBADF without changing buffer, file or cursor state.

Per campaign, F_SETFL produces **476 successes and 128 EBADF results**. I/O
produces **538 three-byte results, 64 EBADF results, one one-byte read and one
zero-byte read**. These counts are derived from the raw observations.

## Evidence checks

The observer retains three complete 144-byte stat snapshots per fixture.
All bytes must be identical across F_SETFL. After I/O, file size and selected
stable identity/accounting fields are checked; timestamp bytes remain in the
retained snapshots but have no cross-I/O equality oracle. Raw descriptor
numbers and timestamps are excluded from cross-kernel behavioral projections.

Sixteen corruption controls change results, OFD flags, descriptor flags,
cursors, each stat phase, buffer bytes, file bytes or the original input,
or truncate/extend the record stream. Every altered stream is rejected.
The saved-evidence verifier rehashes the 16 source inputs and snapshots,
tool identities, kernel, configuration, build receipt, collector, inputs,
controls and initramfs, then decodes all three complete raw streams again.
That final readback earns zero additional execution credit. Source snapshots
are also bound to their original input bytes and hashes; controls must equal
the generated 604 cases and their encoded input. Campaign names, target-kernel
flags, releases and all call/boot counts are checked explicitly. A separate
review executes **25 metadata corruption controls**, all rejected, and repeats
the sixteen raw-stream corruption checks without new Linux execution.

The qualified QEMU binary is version **10.0.13**, SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The pinned kernel SHA-256 is
`52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`.
The development host reports Linux **6.18.64**. Its observations are kept
separate from the pinned-kernel qualification.

An earlier host-only development campaign passes 1,208 tested calls. An
earlier complete campaign also passes 3,624 calls, before independent review
identified the saved-report binding gaps. Both are retained separately; neither
is added to the accepted strict-driver campaign's 3,624-call total. The complete
campaign was rerun after the verifier correction. The pre-interruption draft
was never executed; recovered sources have explicit new identities.

## Reproduction

Use the locked Linux reference kernel, configuration and build receipt,
together with the qualified emulator wrapper and binary:

```sh
python3 tests/linux_ofd_nonblock_reference.py \
  --repository /absolute/path/to/HeptaKernel \
  --kernel-build /absolute/path/to/pinned-linux \
  --qemu /absolute/path/to/qualified-qemu/runtime/run-qemu \
  --qemu-binary /absolute/path/to/qualified-qemu/runtime/usr/bin/qemu-system-x86_64 \
  --output /absolute/path/to/new-campaign
```

The output directory must be absent. `--host-only` explicitly yields
`DEVELOPMENT_OBSERVED`, not pinned-reference PASS. To recheck saved evidence
without another Linux execution, run the same driver with
`--verify-report /absolute/path/to/new-campaign/report.json` while its original
bound inputs and tools remain available. Python optimization mode is rejected.

