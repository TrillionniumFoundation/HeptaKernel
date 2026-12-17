# Native TLS SET in the disk-init syscall path

The default single-process disk-init image appends a TLS owner graph to the
preserved 97-object boot runtime. Its 103 original HIA objects share the same
fixed linker layout, three reserved-stack budgets and existing disk/VFS path.
The integration implements syscall number 158 with ARCH_SET_GS (4097) and
ARCH_SET_FS (4098). The syscall number and option dispatch use their low 32
bits; the desired base, raw option identity and returned Linux result retain
all 64 bits.

## Entry authority and ownership

The actual syscall capture establishes kernel GS before invoking the callback.
After the original callback observer, a separately compiled HIA leaf reads
MSR 0xc0000101. Its full return value is passed directly to
native_disk_init_tls_authorize together with the existing process_state view,
the exact gs_descriptor address and a new exclusive 1024-byte TLS root.

Authorization checks the real single-process lifecycle and complete active-GS
value. Initial ownership is published once. Later entries take an actual
FS/GS snapshot and invoke native_disk_init_tls_accept_user_snapshot; that
ordinary HIA function changes only the cached 32-byte snapshot of a healthy
owner. It preserves identity, phase, generation, frozen material and status.
Legal user selector loads therefore refresh the current task cache without
resetting its lifetime. PENDING, FAILED, stale identity and malformed roots
are refused. The caller's fixed identity is justified by the bound single-BSP,
single-initial-task control flow. Supplying a matching number in an arbitrary
buffer is not task authentication.

Authorization publishes one token at root offset 928. The frame coordinator
requires and consumes it before dispatching any syscall. It changes only raw
RAX on a handled SET. An unhandled syscall returns control code 1 to the
original frame bridge; control code 0 proceeds to the original callback
finish. Every other complete-u64 control value follows the existing terminal
failure path. A provider failure or a FAILED owner cannot be presented as a
normal Linux -EPERM merely because its numeric result is -1.

The remaining 88 tail bytes are zero and have no token, nonce or generation
semantics. The actual interval is exclusive: there is no scheduling, migration,
reentrant syscall or successful fork/clone/exec path in this fixed runtime.

## Native graph and hardware operation

The component contains five typed objects in this order:

1. The derived TLS frame coordinator, retaining all original SET function
   bodies and adding authorize/frame exports.
2. The ordinary TLS owner, including fresh user snapshot acceptance.
3. The unchanged arch_prctl planner/validator.
4. The original privileged FS/GS snapshot provider.
5. The original privileged TLS SET terminal.

The original TLS native prelink gate validates the five-object graph:
22 records, 9 external relocations, capacity 24. The active-GS scalar leaf is
a separate sixth object produced by the unchanged kernel compiler profile.
It has no external call, WRMSR or SWAPGS. The new coordinator imports only the
existing permitted privileged providers; fresh snapshot acceptance is an
ordinary typed import.

The released TLS-call and kernel-TLS compilers are qualified against isolated
copies of their original release source closures. Their source/tool identities
and complete producer inventories remain checked. Different local GNU tools
require a real new qualification; an old receipt is never relabelled with new
paths or tool hashes. The bundle layout is producer/ beside release-project/.
The runtime builder records the actual accepted compiler identity.

For a valid SET, the original path snapshots hardware, constructs the canonical
20-word plan, begins and validates the current owner generation, performs the
original SET terminal, and completes that same invocation. The selected selector
is zeroed and one permitted MSR is written. The unselected base/selector and
active kernel GS are preserved. A requested base at or above 0x7ffffffff000
returns Linux -EPERM without advancing ownership or applying hardware state.
An earlier successful receipt cannot authorize a later refused operation.

## Resident bytes and return transport

The TLS root follows the previous exec_start_late_end at a 16-byte boundary.
All earlier roots and stack positions retain their offsets. The entire new
root must fit one writable, non-executable PT_LOAD and exclude every other
resident allocation and all four active stacks.

| Offset | Bytes | Meaning |
| --- | ---: | --- |
| 0 | 64 | Authenticated binding and current generation |
| 64 | 16 | Last full-u64 SET option and desired base |
| 80 | 32 | Latest actual entry/SET snapshot |
| 112 | 160 | Last canonical SET plan |
| 272 | 320 | Owner identity, lifetime, current cache and frozen material |
| 592 | 128 | Last attempted terminal receipt |
| 720 | 192 | Current completion binding and terminal receipt |
| 912 | 8 | Last terminal return |
| 920 | 8 | Last SET or initialization status |
| 928 | 8 | Single callback token, zero after consumption |
| 936 | 88 | Reserved zero bytes |

A later ordinary syscall refreshes the current snapshot and owner cache while
retaining the last SET request, plan, receipt, completion and frozen successful
material. The field at offset 920 is not the return value of that ordinary
syscall. An invalid SET can leave a previous successful terminal receipt
intact; its own status still records refusal.

The three new assembly calls use the existing 224-byte callback stack debt.
All authorization, dispatch, planning, ownership and result publication are in
HIA. Assembly carries the fixed views/scalars and checks the full-u64 control
returns. There is no additional assembly spill or TLS-specific syscall oracle.

## Final image and stack checks

The final image binder requires an explicit 103-object inventory. It rereads
every raw object, binds every complete text region and applies only declared
relocations. Every .hia.* section equals the complete ordered concatenation of
the admitted owners, including ordinary metadata that now follows the former
boot observer tail. Both linked ELF64 and boot ELF32 images must agree.

The earlier 94/95/96/97 inventory modes keep their exact length and tail checks.
Only the explicit TLS inventory authorizes the six new objects. No single
mixed-profile native gate is claimed for the full runtime.

The mandatory syscall proof includes active-GS, authorization, frame dispatch
and all transitive original SET/owner/provider calls. The pinned TLS instruction
analyzer handles the original isolated SWAPGS sequence. The original bridge,
return adapter, IRQ and terminal paths remain independently analyzed. Reserved
capacities stay 65,536 bytes for synchronous boot, 16,384 bytes for the fault
stack and 262,144 bytes for the syscall path. No larger budget substitutes for
a closed bound.

## Reproducible qualification

The ordinary owner campaign performs 3,965 native entries, including complete
root comparisons, same-allocation reuses, protected-shape refusals and compiled
controls. The old owner lifecycle and original SET component campaigns remain
separate evidence. Static runtime controls bind the actual arguments, complete
status dispatch, all metadata owners, physical roots and transitive stack graph.

The real guest campaign uses PC and Q35, two independently authored ELF
programs and both writable and explicitly read-only disks. Each of six boots
performs 34 actual user syscalls: 20 valid SETs, 5 invalid-base SETs and 9
delegated VFS/GET calls. It compares every 160-byte user return, user-owned
FS/GS observations, the complete 1024-byte final TLS root, the full CPU FS/GS
bases and selectors, all six user memory pages, the original runtime roots,
the complete device snapshot and the unchanged backing disk.

Cases include full-width/high-bit dispatch arguments, mapped and unaligned
bases with real segment loads, both exact admission boundaries, zero bases,
CPL3 selector changes, repeated generations and high 64-bit final bases. The
reference derives expected bytes from requests, authored user data and the
statically bound descriptor address. It never copies observed kernel bytes
into an expected root. Exact results and any failed attempts are retained in
validation/native-disk-init-tls-frame-runtime-20261216/.

GET_FS/GET_GS copyout is still outside this increment and reaches the existing
unhandled result. The campaign observes that boundary explicitly. General
Linux TLS, FSGSBASE, address-space ownership under scheduling, signal return,
SMP and NMI/SMI/MCE preservation need their own implementations and evidence.
The complete Linux rewrite acceptance remains HOLD.

