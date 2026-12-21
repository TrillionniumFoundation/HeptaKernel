# Native uname64 stable snapshot component

This component implements the normal x86-64 uname result publication contract in
actual HIA. Its caller supplies a stable, current 390-byte UTS snapshot. The
component checks that snapshot, selects syscall 63 from the saved register
record, validates the entire output interval, and publishes all six 65-byte
fields. It does not provide UTS namespace authority or install a kernel syscall
route. The coverage row for syscall 63 remains NOT_IMPLEMENTED and complete
Linux acceptance remains HOLD.

## ABI and preconditions

The export is native_uname64 in the qualified
hepta.hia.program.disjoint.v1 profile:

| HIA argument | Exact extent | SysV machine arguments | Access |
| --- | ---: | --- | --- |
| saved | 128 bytes | RDI address, RSI length | read only |
| uts | 390 bytes | RDX address, RCX length | read only |
| user | 4096 bytes | R8 address, R9 length | mutable |

RAX is the raw 64-bit result. The caller must provide three disjoint, accessible
roots and exclusive access to the mutable root. The UTS snapshot must stay stable
for the entire call. The component does not authenticate where the snapshot came
from; supplying the current task's correct snapshot is a caller obligation.

The saved syscall number is the 64-bit word at offset 0. Its low 32 bits must
equal 63, following native Linux x86-64 syscall-number handling. The output
address is the full 64-bit word at saved offset 24. The caller's logical user
window is [0x600000, 0x601000). The valid output starts form the closed interval
[0x600000, 0x600e7a], comprising 3707 addresses. Comparing the pointer directly
with end minus 390 avoids a wrapping pointer-plus-length check. No guest pointer
is reinterpreted as a host address inside HIA.

The snapshot is the full new_utsname record:

| Field | Offset | Bytes | Required terminal NUL |
| --- | ---: | ---: | ---: |
| sysname | 0 | 65 | 64 |
| nodename | 65 | 65 | 129 |
| release | 130 | 65 | 194 |
| version | 195 | 65 | 259 |
| machine | 260 | 65 | 324 |
| domainname | 325 | 65 | 389 |

This bounded normal-personality component requires the complete sysname field
to be Linux followed by 60 zero bytes, and the complete machine field to be
x86_64 followed by 59 zero bytes. The other four fields are opaque bytes with
their final byte zero. Bytes after an embedded NUL are preserved. The component
does not serialize these fields using string lengths.

Prechecks occur in this order: exact root extents, low32 syscall number, six
terminal NULs, normal sysname/machine identity, and complete full64 output range.
Only then do six fixed 65-byte loops write the record. All precheck refusals
preserve every byte of all three roots. Success returns zero and changes only
the selected 390-byte user interval.

| Result | Meaning within this component |
| --- | --- |
| 0 | Complete 390-byte publication |
| -22 | Incorrect root extent or invalid snapshot |
| -38 | Low32 syscall number is not 63 |
| -14 | Output interval is outside the supplied logical user window |

These validation errors describe this component's ABI. They do not assert that
Linux's own internal sys_newuname has identical root/snapshot arguments or
validation errors.

## Linux reference and fault semantics

The Linux source identity is commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d, matching the repository Linux lock.
The vendored UAPI header is the exact upstream include/uapi/linux/utsname.h.
The author also binds the already-vendored kernel/sys.c implementation and the
native x86-64 syscall table. All three complete files are checked by size,
SHA256 and Git blob identity; the header's own provenance is recorded in
tests/linux_reference/uname_locked/identity.json.

Pinned sys_newuname snapshots the complete new_utsname under uts_sem, copies it
to user memory, and then applies personality-dependent release and architecture
overrides. copy_to_user failure can leave a written prefix. This component's
precheck refusal guarantee is not a claim that Linux EFAULT is atomic.

tests/linux_reference/uname64_oracle.c uses the pinned UAPI type and raw syscall
63, records all 390 returned bytes, queries the actual process personality
without modifying it, and executes successful and faulting pointer cases against
a real mmap/mprotect window. Complete accessible pages are retained after
faults; no zero-write condition is imposed on Linux fault observations. Its
host kernel release is captured in the raw snapshot. Executing this oracle
does not claim that the host runs the repository's pinned kernel.

The native tests feed the captured Linux snapshot into the actual HIA component.
Independent Python fixtures also exercise variable-length and embedded-NUL data.
They do not manufacture a running HeptaKernel release or namespace identity.

Primary source links:

- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/utsname.h
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/sys.c
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/syscalls/syscall_64.tbl

## Reproduction and evidence boundaries

Pure source, model and parser checks require no compiled HIA:

~~~sh
python3 -I -S -B tools/author_x86_uname64.py
python3 -I -S -B tests/test_uname64_contract.py
python3 -I -S -B tests/test_x86_uname64.py
~~~

The actual native campaign requires the existing, unchanged qualified core and
disjoint compiler releases. An output directory must be new.

~~~sh
python3 -I -S -B tests/test_x86_uname64.py \
  --native \
  --compiler /absolute/qualified/core-compiler/native-compiler \
  --disjoint-compiler /absolute/qualified/disjoint-compiler \
  --output /absolute/new/uname64-native-output
~~~

The build invokes the original disjoint qualification loader, compiles the
complete HIA twice with an empty PATH, and uses the unchanged unified native
prelink24 gate. It seals and admits one object with one ABI record and zero
external relocations. Exact source inputs, compiler identities, both compiler
outputs, gate inputs/outputs, complete object text, complete linked text,
export extent, ABI bytes and loaded text are bound and reread. The native
support is derived from the original vfs_getcwd_native_support.py verifier,
whose full-file identity remains pinned. No old gate or lock is weakened.

The ordinary campaign requires 4730 calls: 4525 publications and 205 refusals.
It covers all 3707 legal output offsets, every snapshot byte, all four opaque
fields at lengths 0 through 64, nonzero data after embedded NULs, high pointer
bits, high syscall-number words, x32-number rejection, full-width root extents,
precheck precedence and irrelevant saved registers. Complete roots plus
32-byte canaries on both sides of each root are compared.

A separate protected-page worker requires 26 further calls. Each root receives
a separate three-page mapping with inaccessible pages on both sides. Saved and
UTS middle pages are actually read only; the user middle page is writable.
Logical roots are tested at the start and end of their accessible page.
Empty-root rejection passes an address in an inaccessible guard page and
requires return before any load. /proc/self/maps permissions and complete
middle-page bytes are recorded before and after each call. These are host
mapping tests, not kernel-mode page-fault or owned-usercopy qualification.

Input trace records are flushed before calls, and output records retain all
root bytes and canaries or complete protected pages. A source-independent byte
model compares every output. Saved replay rederives all fixtures and results,
checks all captured Linux pages, verifies the original native build and
command bindings, and makes zero new subject calls or guest executions:

~~~sh
python3 -I -S -B tests/test_x86_uname64.py \
  --native --verify-only --report /absolute/uname64-native-output/report.json
~~~

The ordinary, protected, Linux-reference and replay counts are reported
separately. Merely running the pure tests or compiling the HIA cannot create
an actual-native PASS. A campaign failure keeps its output directory, partial
trace and command stdout/stderr; subsequent attempts use new directories.

## Remaining integration work

A runtime owner must select and stabilize the current task's UTS namespace,
provide authoritative identity strings, and apply the requested personality
semantics. The existing owned-usercopy path must validate and transport the
390-byte result. The runtime dispatcher must route native syscall 63, bind this
new object into its original qualified graph and stack proofs, and execute the
real guest path. Namespace changes, concurrency, UNAME26, compatibility
architecture overrides and Linux fault-recovery semantics need their own
evidence. None of those claims is supplied by this standalone component.

