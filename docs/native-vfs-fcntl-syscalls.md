# Native F_SETFD from saved registers through real exec

`src/x86_vfs_fcntl_syscalls.hepta` adds the Linux `fcntl(F_SETFD)` branch to
the existing bounded canonical VFS syscall owner. HIA reads the saved
registers, resolves the current descriptor generation, invokes the original
flags primitive and returns the complete Linux result. The existing scalar
owner remains an exact source closure for every other request.

The qualification includes native host execution, real PC/Q35 native raw
SYSCALL capture, and the effect of setting and clearing `FD_CLOEXEC` on an
actual file-backed exec. The exec case retains its existing assembly capture
and return profile. Native raw capture and exec are qualified separately in
this increment; their combination remains open. Full Linux acceptance is
**HOLD**.

## ABI and exact operation

The ordinary Core compiler exports `f0(readbuf, mutbuf, mutbuf) -> u32`.

| View | Exact size | Meaning |
| --- | ---: | --- |
| Saved registers | 128 bytes | Kernel-owned, read-only register view |
| Reply | 96 bytes | Complete result in word 0, followed by 88 zero bytes |
| Canonical state | 8992 bytes | Eight FDs, eight OFDs and two bounded inodes |

View lengths are checked before payload reads. A wrong length, including a
9024-byte state view, returns Core status 1 and changes nothing. Correctly
shaped syscall number 72 with low-32-bit command 2 takes the new setter.
Every other request delegates to the complete frozen scalar entry, including
its full-width syscall-number check, existing lseek and F_GETFD behavior,
and the finite profile's `-95` result for other fcntl commands.

For F_SETFD, the FD is narrowed to 32 bits. For an in-range descriptor, HIA
reads its current generation and supplies operation 1, the saved RDX value
and capacity 8 to the adapted original flags entry. The original primitive
retains only `argument & 1`. Unknown upper argument bits do not create flags.
A valid setter returns 0; an absent or out-of-range FD returns `-9`. The
original owner still validates the addressed FD row, sidecar generation and
existing flag encoding. A malformed owner result is normalized to `-5` by
the unchanged scalar result code.

This matches the raw x86-64 Linux calls retained in the reports. The Linux
[fcntl implementation](https://kernel.googlesource.com/pub/scm/linux/kernel/git/stable/linux.git/+/refs/heads/linux-6.18.y/fs/fcntl.c)
declares unsigned-int FD and command arguments and masks the F_SETFD argument
with `FD_CLOEXEC`. The
[F_GETFD/F_SETFD interface description](https://www.man7.org/linux/man-pages/man2/F_GETFD.2const.html)
specifies descriptor flags and closing on successful exec. The executable
Linux comparisons also verify that a failed exec preserves the flags and
open descriptions; the documentation alone is not the test oracle.

Only the selected sidecar flag word, at `264 + 16 * fd`, may change. The
underlying primitive writes that addressed word even if its value is already
correct. No-op success therefore means unchanged bytes, not absence of a
store to the addressed flag word. Other descriptors, shared OFDs, file
cursors, inode bytes and generations remain unchanged. The caller still
owns live, disjoint views and exclusive state access. This adds no SMP or
concurrent descriptor-table publication protocol.

## Closed HIA composition

The new source has **27 functions and 130 blocks**. Its executing ordinary
native text is **40,489 bytes**. The scalar source is frozen at SHA-256
`d654486edcc474ad000e7c2f051cebae82c1285d28364393985d3162ede0dc64`.
`tests/vfs_fcntl_syscall_support.py` requires its entire 25-function payload
to occur once and checks every inherited function byte for byte. The added
setter entry is exactly the prior flags entry with three declared edits:

- Rename its entry to `fc_setfd`.
- Change the constant operation from getter 0 to setter 1.
- Read the argument from saved RDX at offset 40 instead of supplying zero.

The original validation, flag-mask/store blocks and five flags helpers are
unchanged. The new first function selects F_SETFD and otherwise calls the
frozen scalar entry. No foreign call, compiler opcode, host implementation,
allocator or opaque target-code injection is added.

## Native host evidence

The host campaign executes **3,940 differential calls** against separately
compiled original native flags/scalar objects. Valid states also use an
independent canonical-state model. Each call compares the full input, reply,
state and surrounding canaries.

| Differential group | Calls |
| --- | ---: |
| F_SETFD FD/command/argument boundaries | 3072 |
| Delegated F_GETFD arguments | 80 |
| Delegated signed seek boundaries | 576 |
| Delegated OFD generation/no-op seeks | 24 |
| Delegated unsupported syscall numbers | 9 |
| Delegated wrong view lengths | 15 |
| Addressed FD/sidecar corruption | 36 |
| Arbitrary unrelated state tails | 128 |

An additional **24-step history** composes the actual native open, dup,
close and lowest-slot reuse owners with the new setter. Duplicates share an
OFD and cursor but retain independent descriptor flags. Closing and reusing
the slot resets the flags according to the original lifecycle owner.

Protected-memory execution supplies 14 exact start/end-boundary calls,
10 inaccessible-tail/state calls and four inaccessible shape preflights.
Saved registers are read-only. A valid setter can access the 384-byte FD
prefix while all **8608 unrelated tail bytes are inaccessible**. Invalid
FDs and unrelated commands can return without a readable state payload.
The getter's existing read-only behavior remains part of delegated checks.

Nine separately compiled semantic controls are detected from normal native
returns: wrong argument register, wrong FD register, stale generation,
getter substituted for setter, missing command narrowing, missing FD
narrowing, missing flag mask, skipped sidecar identity and an unrelated
state-tail write. A compiler refusal, crash or timeout receives no control
credit. Every object is compiled twice with empty PATH, and its complete
native text must equal the executing shared object's text.

The raw Linux host comparison contains 64 setter calls and 128 getter
observations, invalid-FD boundaries, actual descriptor reuse, a failed
exec, and a successful child exec with independently observed surviving
descriptors. Those host exec calls do not count as HeptaKernel guest exec.

A separate reviewer executes 272 additional native calls without importing
the campaign's oracle: 264 byte-constructed ABI cases and eight successful
setters with the complete declared tail inaccessible. Its source and shared
object hashes match the final campaign. This review and its raw script are
retained separately and do not expand the campaign's 3940-case count.

## Real native raw-SYSCALL guest

`tests/vfs_fcntl_syscall_scenario.py` defines an independent 77-call lifecycle.
On each of PC and Q35 it executes **24 F_SETFD**, **27 F_GETFD**, and two
existing-policy unsupported commands among open, dup, read and close calls.
The raw Linux replay matches 75 calls. Its two unsupported-command phases
are explicitly excluded because this bounded profile retains `-95` for
F_GETFL/F_SETFL; this work does not implement those commands.

The qualified native capture terminal still owns SWAPGS, stack exchange,
raw register capture and IRET return. Its HIA frame adapter produces the
saved view. The scalar integration macro's existing single ABI call site
now links to the new F_SETFD owner. The obsolete standalone flags export is
absent. The boot object has no assembly SWAPGS, IRET or SYSRET site.

An independent linker wrapper records the exact pointers and lengths,
saved input, 96-byte reply, and all **8992 state bytes before and after every
fcntl call**. It transports the ABI, calls the original native function and
copies bytes to a diagnostic port. It contains no FD, command, generation,
flag or result decision and does not write owned state. The harness joins
these records to the actual native raw capture and return records and
compares full state against the independent lifecycle model.

The two positive guests contain **154 real captures and returns**, including
**106 native fcntl calls and 48 setters**. Three compiled HIA mutants each
run on both boards. Wrong argument selection and an unmasked flag fail at
the next real getter; an unrelated final-state-byte write completes the
77-call workload before the existing final-state observer rejects it. These
six control guests contain 170 calls and are reported separately.

## Real file-backed exec effect

`tests/vfs_fcntl_exec_scenario.py` changes the original exec prefix so the
new setter determines its CLOEXEC outcome:

| Descriptor | Initial acquisition | F_SETFD effect | Actual new ELF result |
| --- | --- | --- | --- |
| 1 | Open without CLOEXEC | Set bit 0 | EBADF after exec |
| 3 | Open without CLOEXEC | Set bit 0 | EBADF after exec |
| 5 | Open without CLOEXEC | Set bit 0 | EBADF after exec |
| 4 | Open with CLOEXEC | Clear bit 0 | Survives with independent cursor |
| 2 | Dup of descriptor 1 | Set, then clear | Survives with shared cursor |
| 6 | Dup of descriptor 5 | No setter needed | Survives with its original cursor |

The existing file-exec profile deliberately rejects the raw-capture macro.
This qualification retains that boundary and the original exec publisher.
Inside an isolated fixture copy, an ABI-only bridge copies the existing
120-byte legacy capture unchanged into a 128-byte saved view with a zero
padding word. It calls the identical native F_SETFD object with the 8992-byte
canonical prefix. The observer records the whole underlying **9024 bytes**,
including the 32-byte exec pin, and checks that the pin is unchanged by every
fcntl call. Exact high-half ABI pointers are bound to the linked symbols.
The shared production assembly files are not changed by this harness.

Each board executes **58 actual CPL3 calls**, including six setters and
20 native fcntl calls. Five failed exec requests preserve the full canonical
state, old mappings and old program bytes. The subsequent real native exec
publishes new executable pages and CLOEXEC state, then enters the unchanged
ELF payload. That payload reads descriptor flags, shared and independent
cursors and file bytes, uses freed slots, writes the expected final file
contents and exits with status zero. The final full 9024-byte state is also
emitted and independently compared, rather than inferred solely from a
serial success marker. Linux executes the identical ELF bytes after the
same 37-call prefix and produces the same final file contents.

A separately compiled native exec-owner control omits CLOEXEC publication.
On both boards the actual new ELF's first getter then observes the retained
descriptor and reaches its exact CPL3 failure trap. The complete pre-exec
setter snapshots remain correct. This distinguishes successfully setting
the sidecar from actually consuming it during exec.

The complete qualification has **12 guest runs: four positive and eight
compiled controls**. Positive execution totals **270 CPL3 calls, 146 native
fcntl calls and 60 setters**. Only 154 of those calls use native raw capture;
the 116 calls in the exec profile retain its existing assembly capture and
return. These totals describe this finite campaign, not new broad Linux
syscall or VM coverage credit.

## Reproduction and remaining work

With the pinned Core, kernel and raw-capture compilers available:

```sh
make -f Makefile -f tools/vfs_native_fcntl_syscalls.mk -j3 \
  test-vfs-fcntl-syscalls test-guest-native-vfs-fcntl-syscalls \
  test-guest-native-vfs-fcntl-exec \
  HEPTA_COMPILER=/absolute/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/kernel-compiler \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/syscall-compiler \
  QEMU=/absolute/qemu-launcher QEMU_BINARY=/absolute/qemu-system-x86_64 \
  NATIVE_VFS_FCNTL_HOST_OUTPUT=build/new-fcntl-host \
  NATIVE_VFS_FCNTL_GUEST_OUTPUT=build/new-fcntl-guest \
  NATIVE_VFS_FCNTL_EXEC_OUTPUT=build/new-fcntl-exec
```

Output directories must be new. If the main Makefile already includes the
new tools file, omit the second `-f` argument. The guest harnesses use separate
source workspaces, retain original and derived fixtures, and re-read live
source hashes on completion. Source, executing objects, ELF/Multiboot bytes,
raw state/capture/trace files, Linux references and execution identities are
retained under `validation/native-vfs-fcntl-syscalls-20261207/`.

This adds no F_SETFL/F_GETFL implementation, general fcntl command family,
unbounded descriptor table, persistent filesystem, process ownership or SMP
FD publication. The independent dup/close syscall rewrite and general
raw-capture/exec composition remain separate work. Bootstrap, diagnostic
observation and parts of VFS orchestration still contain explicit assembly.
Full assembly removal and full Linux acceptance remain open.
