# Native positional I/O through actual file-backed exec

The complete second campaign passes **18 actual PC/Q35 guest runs** against the
native positional owner at source SHA-256
`94d9f80f807632327accf3429d298f53509997b597f0929d7e7e378897d31265`.
The 69,160-byte executing native text has SHA-256
`5385b49d67c683592a9e319f2d3fdb4d495952143c6e0918e38be902d501b748`.

Each normal guest executes 71 raw CPL3 syscalls, including an actual file-backed
exec and 18 calls to the complete 9024-byte native `pread64`/`pwrite64` owner.
Three positional writes create and repair the executable before exec; the
remaining 15 positional calls execute from the published image. Both boards
together provide 142 raw captures, 36 native positional calls (20 reads and
16 writes), and 30 positional calls after actual exec. Every one of the 18
normal/refusal/control guests publishes and enters a real executable image.

## Observed behavior

The fixture sends the actual fourth syscall argument through R10 and compares
the complete raw and selected return frames. It checks nonzero offsets, negative
offsets, `INT64_MAX`, FD error precedence and this numerical-address regression:

| Descriptor / user address | Offset and count | Required result |
| --- | --- | --- |
| Invalid FD, valid user address | `INT64_MAX`, 1 | `-EBADF` |
| Valid FD, valid user address | `INT64_MAX`, 1 | `-EINVAL` |
| Valid FD, address `1 << 47` | `INT64_MAX`, 1 | `-EFAULT` |

The last row is also executed by the identical ELF on the real host Linux
kernel. Numeric address validity precedes positive offset overflow; actual
mapped-window admission remains a separate later bounded-profile policy.

Actual post-exec `pread` observes executable bytes without moving the cursor.
`pwrite` is followed by ordinary reads and `lseek` to observe its preserved
shared cursor. A new append descriptor and its duplicate observe Linux-style
`pwrite` append behavior and independent positional reads. Sparse writes are
read back with their complete zero-filled gap. Every native call compares the
entire 9024-byte state, 4096-byte user page and immutable saved request. Normal
positional calls leave all FD/OFD metadata and all 32 executable-pin bytes
unchanged; `pread` leaves the entire canonical state unchanged.

The normal 3734-byte ELF remains below the existing 3840-byte executable limit.
It also executes successfully on Linux 6.18.64: 37 setup raw syscalls match, the
program checks its own post-exec data and registers, and final beta bytes are
`UVWXYGO!\0\0xy`. This host comparison is not a new Linux 7.3.4 reference-guest
qualification.

## Refusals and compiled controls

Four runs inject a malformed active-pin version or an inconsistent writable
descriptor to the active executable. The correct native entry returns `-EIO`
without data/state publication, followed by the precise deliberate user trap.

Twelve runs execute six separately compiled erroneous HIA controls: omitted pin
check, omitted active-writer check, RCX read instead of R10, publication at zero,
a store into the actual shared OFD cursor, and ignored append publication. The
original native owner creates the ELF in every control run. Only after an
observed exec publication does the test-only wrapper select the erroneous
object. All original and erroneous native text sections are bound byte-for-byte
to their linked images. Each control reaches its exact independent user failure
and first full-state/data disagreement; a compiler failure, unrelated fault or
timeout is not a detected control.

The generic raw-capture/file-exec refusal guard remains unchanged. The isolated
fixture preserves both the pre-exec and post-exec stack-canary comparisons.
The remaining sequential I/O path is its original separately qualified path;
this increment replaces positional coordination with one native HIA call.

## Retained failures and custody

`summary.json` gives the compact results and exact identities. `report.json.gz`
contains the complete unmodified successful report; the decompressed report
hash is in the summary. `qualified-originals.tar.xz` retains 516 original
files, including 169 frozen inputs, derived fixtures, all source/object/ELF
bytes, exact raw capture and state streams, QEMU traces, process/log receipts
and the Linux comparison. `MANIFEST.json` indexes both archives. `custody.json`
records the static reread of all original inputs, emitted text, linked images,
stream hashes and archived bytes. Collection performs no new target execution.

`development-originals.tar.xz` retains 771 files from two earlier attempts:

* The pre-fix PC regression produces 55 real captures, 10 native positional
  calls and one actual exec, then returns `-EINVAL` instead of `-EFAULT` at
  exact phase 54. All earlier frames/returns and complete data/state effects
  match. Its original campaign remains `FAIL`; an additional artifact-only
  review identifies the precise known regression. It has zero qualified guest
  credit.
* The first corrected-source campaign completes 12 observations, then its
  observer expects the `publish-at-zero` control to reach a later write. That
  control also changes reads, so the real first post-exec read already fails
  the user's byte check. The second campaign corrects only the independent
  model and expected terminal. Production HIA and the ELF workload are
  unchanged. The first campaign remains `FAIL` and is not counted as a
  complete qualification.

## Reproduce

```sh
python3 -I -S -B tests/test_guest_native_vfs_exec_pio_syscalls.py \
  --compiler /absolute/path/to/core/native-compiler \
  --kernel-compiler-dir /absolute/path/to/kernel \
  --capture-compiler-dir /absolute/path/to/syscall \
  --qemu /absolute/path/to/qemu-system-x86_64 \
  --output build/new-exec-pio-guest-run
```

For a QEMU launcher script, add `--qemu-binary` with the actual emulator ELF.
The recorded runtime is Debian QEMU 10.0.13 under TCG. Assembly still handles
outer coordination and independent observations. The contract remains one
exclusive canonical owner and an already mapped, disjoint user page. Arbitrary
faultable copying, SMP publication, persistent storage and full Linux ABI
coverage remain open. Full acceptance remains **HOLD**.
