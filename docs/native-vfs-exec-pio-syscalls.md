# Native positional I/O with an executable pin

`src/x86_vfs_exec_pio_syscalls.hepta` implements `pread64` and `pwrite64` over
the complete 9024-byte canonical descriptor, shared-open-file, inode and
executable-pin state. One native HIA call performs routing, numerical and mapped
user-range admission, complete graph and pin validation, transfer calculation,
byte copying and inode publication. The positional offset comes from saved R10
at byte 64 of the original 128-byte SYSCALL capture.

The current source is 86,484 bytes with SHA-256
`94d9f80f807632327accf3429d298f53509997b597f0929d7e7e378897d31265`.
Its 69,160-byte native text has SHA-256
`5385b49d67c683592a9e319f2d3fdb4d495952143c6e0918e38be902d501b748`.
The source binds 42 unchanged function bodies from the earlier sequential
owner and positional admission helper, plus four new functions. The original
graph, pin, byte-copy and sparse-gap routines remain independently identified.

## State and error contract

The call receives an immutable saved128 view, an already mapped 4096-byte user
page at logical address `0x600000`, and one exclusively owned canonical state.
Every positional call preserves all FD/OFD bytes and all 32 pin bytes. `pread64`
preserves the complete canonical state. A successful nonempty `pwrite64` changes
only the selected inode's data, size and epoch; it never advances the shared
cursor or OFD epoch. Append writes use the inode's end, and sparse writes clear
the gap before publishing their data.

Admission has a deliberate order:

1. Check exact view sizes and the complete syscall number.
2. Reject a negative positional offset before descriptor lookup.
3. Validate the addressed FD and access mode, using Linux's low 32-bit FD value.
4. Validate the numerical user range against the fixed four-level x86 limit
   `USER_PTR_MAX = 2^47 - 4096`.
5. Reject a positive offset plus length beyond `INT64_MAX`.
6. Admit the complete bounded user window, validate the complete canonical graph
   and pin, and reject an inconsistent active executable writer.
7. Compute the transfer and publish only its permitted effects.

Numerical address admission and mapped-window admission are separate. NULL is
numerically a user address; a NULL buffer combined with positive offset overflow
therefore returns `EINVAL`. An address above the numerical limit returns
`EFAULT` before that overflow check. An invalid descriptor still returns
`EBADF` first. Zero-length calls above `USER_PTR_MAX` also return `EFAULT`.
These rules are grounded in the locked
[Linux read/write implementation](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/read_write.c)
and its [x86 numerical access checks](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/uaccess_64.h).

The file has a fixed 4096-byte capacity. The profile admits the whole mapped
window before deciding EOF; Linux may avoid touching an unmapped buffer at EOF.
That stricter bounded behavior is documented and excluded from the claimed
Linux-equivalent subset. This is not general faultable copying, partial-fault
semantics, a five-level address-space profile, concurrent state ownership or
general Linux file storage.

## Executed qualification

| Evidence | Observed result |
| --- | --- |
| Host complete-state campaign | 6447 comparisons of result, whole saved request, 4096-byte user page and 9024-byte canonical state |
| Additional independent object model | 3752 matching calls in the model's shared contract |
| Actual original native owners | 5074 owner invocations and 2537 positional RAM invocations, with separate route, graph, pin and admission checks |
| Protected-memory campaign | 18 checks, including physically read-only FD/OFD, other-inode and pin extents |
| Host compiled controls | 13 distinct erroneous HIA implementations detected |
| Actual Linux host comparison | 2160 matching raw positional calls, including crossed descriptor/address/offset errors |
| PC/Q35 guest campaign | 18 processes: two normal, four state refusals and twelve runs of six distinct compiled controls |
| Normal guest observations | 142 raw captures and 36 native positional calls, including 30 positional calls after actual exec |
| File-backed execution | All 18 guests publish and enter a real executable image |
| Identical ELF on Linux | The same 3734-byte ELF passes 37 setup calls, actual exec, post-exec assertions and final-file checks |

The actual Linux host was 6.18.64. Source-level comparison uses the pinned 7.3.4
source; this batch does not claim a newly booted 7.3.4 reference guest.

The guest independently checks raw and selected return frames, complete input,
user and canonical-state extents, R10 offsets, shared-cursor preservation,
append behavior, sparse zeros and the numerical-range regression. The normal
final beta bytes are `UVWXYGO!\0\0xy`. The ELF remains below the original
3840-byte executable limit.

The six guest controls omit pin admission, omit the active-writer check, read
RCX instead of R10, force the effective position to zero, write the actual shared
OFD cursor, or ignore append publication. Each original owner first constructs
and executes the real ELF; the incorrect object is selected only after exec.
Detection binds the precise independent user failure and complete observed
effect. Production text and every incorrect text section are compared with
their linked images. An unrelated exception or timeout provides no credit.

## Evidence and retained development failures

The [host evidence](../validation/native-vfs-exec-pio-host-20261208/README.md)
retains all 500 files from six attempts. The final report is the sixth run;
earlier failures and narrower successful campaigns retain their original
status and source snapshots. The numerical-ordering bug was found before this
source was published. An earlier comparison also exposed the documented EOF
window-policy difference; the final claimed subset states that boundary.

The [guest evidence](../validation/native-vfs-exec-pio-guest-20261208/integration.md)
retains 516 qualification files and 771 development files. A pre-fix guest
reproduces the exact wrong `EINVAL` after real exec. The first corrected-source
campaign preserves its observer error concerning the zero-position control;
the final independent model handles its effect on reads as well as writes.

The host checker later gained actual owner-call counters and a more specific
end-range control. A separate static receipt regenerates all six selected guest
controls and verifies that they remain byte-identical to the executed inputs.
It does not relabel the original guest input hashes or claim another guest run.
The root integration receipt rereads both guest archives and all current input
differences. Historical failures and full-Linux HOLD remain explicit.

## Reproduce

```sh
make -j2 test-vfs-exec-pio-syscalls test-guest-native-vfs-exec-pio-syscalls \
  HEPTA_COMPILER=/absolute/path/to/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/path/to/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/path/to/syscall \
  QEMU=/absolute/path/to/qemu-launcher \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64 \
  NATIVE_VFS_EXEC_PIO_HOST_OUTPUT=build/new-exec-pio-host \
  NATIVE_VFS_EXEC_PIO_GUEST_OUTPUT=build/new-exec-pio-guest
```

Use fresh output paths. `tools/vfs_native_exec_pio_syscalls.mk` and the dedicated
workflow reproduce the original Core, kernel and raw-capture compiler locks.
Local results above do not imply a completed remote Actions run. Outer boot,
dispatch and observation code still includes assembly, and the remaining
sequential/openat paths retain their separate qualifications. General paging,
process lifecycle, filesystems, SMP and full Linux acceptance remain open.
