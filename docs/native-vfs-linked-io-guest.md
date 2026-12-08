# Linked native I/O after actual file exec: prepared guest campaign

Status: **NOT_EXECUTED**. These five new guest/scenario/assembly files were
prepared and statically reviewed after the execution environment became
offline. They are not recovered bytes from a completed guest run. No generated
ELF, boot image, native observation or QEMU result is claimed for this revision.
The host qualification of main commit
`c75d1f1b415c3686303dfa72361b34baf41538ed` remains a separate result.

## Subject and observations

The intended guest replaces the outer assembly selection of read, write,
pread64 and pwrite64 with one native HIA dispatcher call. Its imports retain
the existing sequential and positional provider bodies. Other syscall
coordination, bootstrap and independent observers still contain assembly.

The fixture retains the previous actual file-backed CPL3 exec publication and
new-image startup witness, then executes a mixed 33-call program. The model
checks the complete 9,024-byte descriptor/OFD/inode/executable-pin state,
the complete user window, the captured request and complete selected return
frame. A normal complete run is expected to contain 71 raw captures, one file
exec publication, 19 router observations and 18 observations for the four I/O
syscalls. These are expected assertions, not measured results.

The ordinary program uses unknown syscall 4095 for its ENOSYS case and is also
prepared for actual Linux execution. A separate high-number case tests the
current strict HIA full-width-number profile. It is not counted as Linux
equivalence: Linux sign-extends the low 32 bits, and the separate normalizer
draft has not been adopted into this guest.

The full campaign is configured for 17 cases on both PC and Q35, hence 34
expected QEMU invocations. It includes ordinary and high-number cases,
state/canary and executable-pin/writer conditions, and compiled incorrect
routers/providers. Case filtering is a development subset; a subset may not
claim complete campaign acceptance.

## Source and linker binding

Every three-object bundle must match the exact input digest recorded by the
actual native prelink gate. Its complete bytes must equal the canonical
borrowed-view bundle of the exact compiler objects. The independent object
offset/length table, per-object compiler receipts, final ELF symbols and every
text byte are checked; only the two declared rel32 operands may change.

Static review corrected three specific draft issues before publication:
a missing gate-input digest comparison, object filtering by a dictionary key
instead of the actual exported symbol, and the scalar bundle magic used where
the borrowed-view HIALVS01 format is required. The first positional request's
entire pre-call user page is also checked. These corrections have not been
validated by execution.

## Reproduce in a fresh output directory

The runtime needs the locked Core binary and the locked kernel, raw SYSCALL
capture and borrowed-view compiler directories. The dedicated branch workflow
bootstraps all four from the pinned upstream checkouts, runs the host campaign,
and then runs the complete guest campaign without a case filter.

```sh
make test-guest-native-vfs-linked-io \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/path/to/syscall-capture-compiler \
  QEMU=/usr/bin/qemu-system-x86_64 \
  QEMU_BINARY=/usr/bin/qemu-system-x86_64 \
  NATIVE_VFS_LINKED_IO_GUEST_OUTPUT=build/linked-io-guest-r1
```

Keep the entire output directory, including its isolated source workspace,
outer and worker reports, compiler outputs, gate bundles, final ELFs, boot
images, QEMU logs, traces and raw frame/state streams. A queued workflow, static
review or a file hash is not a passing guest result.

This branch changes no whole-kernel acceptance flags. Faultable arbitrary
user memory, general process-owned VFS, concurrent mutation, the remaining
assembly path, general syscall dispatch and other architectures remain open.
Full Linux acceptance remains **HOLD**.
