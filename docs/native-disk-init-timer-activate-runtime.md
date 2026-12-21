# Native default timer activation

The default bootstrap calls the published
[native timer activation coordinator](native-disk-init-timer-activate.md)
through its released timercall compiler. The runtime appends one object to the
authenticated 98-object prefix. All 98 native objects, the existing timer-start
provider and ordinary closed graphs remain in the ordered inventory.

## Interface and sequence

The coordinator takes observation:mutbuf, state:u64, descriptor:u64 and
irq_top:u64. The five machine arguments are rdi=observation address,
rsi=16, rdx=original IRQ state, rcx=original GS descriptor and r8=original IRQ
stack top. The bootstrap binds all 33 argument bytes, the five-byte direct
call and the nine-byte full-u64 refusal guard in both ELF containers.
Successful return is immediately followed by phase 11, the existing entry
counter and initial-frame transport. Nonzero full-width status reaches the
existing fatal path before that continuation.

The 16-byte observation is the original timer_start_state root: calls at
offset 0 and status at offset 8. HIA increments the count modulo 2^64 before
its single original terminal call and stores the complete u64 result after
the terminal returns. The provider sees the new count and the previous
status. Wrong buffer length refuses before writes or imports. The assembly
count increment and status publication are removed. IRQ state, descriptor,
IRQ stack, provider code, IRQ callback, rearm and EOI behavior are unchanged.

The physical observer binds all four ranges to the existing writable PT_LOAD
and resident root inventory. It checks pairwise disjointness, the descriptor
prefix within user_context, the complete IRQ stack and exclusion of the boot,
fault and syscall stacks. The observation's initial ELF bytes are zero;
the loader must implement ELF BSS zero fill. The runtime still requires one
BSP, stable exclusively owned roots and no concurrent scheduling.

## Native and metadata custody

The native build retains the complete predecessor report by path, byte count
and SHA-256. It rereads every source, compiler, tool and object. A separate
two-object component build confirms the new caller and the original kernel
producer. Both raw and renamed terminal objects must be byte-identical to the
existing prefix provider; the duplicate component provider is never linked
into the runtime.

The final inventory contains 99 unique paths. The new caller is object 98;
its original provider remains at its authenticated earlier position. The
runtime observer requires unique caller/provider exports, the complete
caller text with only its declared rel32 displacement changed, complete
unchanged provider text and exact final symbol info, visibility, size and
text section membership.

The sole .hia.tabi contributor is object 98. Its contract-ten HIATMW01 block
is exactly 672 bytes with two independently specified records and one import
call. Both ELF64 and ELF32 must contain the complete original metadata with
type 1, flags 0 and alignment 8. All other proof fields agree across the two
image classes. Extra metadata contributions, altered signatures, remapped
providers, extra bytes, changed complete text or stale object hashes refuse.

The existing .hia.babi aggregate retains all three blocks, 2,656 bytes, eight
records and five call sites at indices 91–93. Only its ordered inventory
count and input fingerprint change from the authenticated 98-object
predecessor. Existing ordinary prelink gates and allowlists are unchanged;
the structural observer does not claim a general mixed-profile prelink gate.

## Required validation

The derived bootstrap is checked against the immutable runtime98 source and
its earlier runtime97 derivation. Assembly call count remains 25. The native
build and saved readback must recompute all four original stack proofs:

| Stack | Capacity | Required policy |
| --- | ---: | --- |
| Boot | 65,536 bytes | Three times the computed bound plus 4,096 bytes |
| Fault | 16,384 bytes | Existing first-entry policy |
| Syscall exit | 262,144 bytes | Existing exit/callback policy |
| Callback finish | 262,144 bytes | Existing callback policy |

The predecessor boot proof required 65,056 bytes. That result supplies no
timer99 credit: the complete new image must pass all four limits again.
No capacity or proof policy is enlarged.

The runtime binding campaign checks predecessor custody, every transport
byte, physical ranges and the independent 93-control timercall campaign.
Native objects and altered ELF controls are inspected only; privileged
terminals are never executed on the host. Successful building and readback
still do not assert guest qualification. Actual timer/guest reports are
required separately. Scheduler integration and full Linux acceptance remain
unqualified.

## Build and test entry points

The existing default builder and immutable cache now require
--timercall-compiler-dir in addition to the twelve prior toolchain inputs.
The Make variable is HEPTA_TIMERCALL_COMPILER_DIR; it must select the released
compiler directory, with no candidate fallback.

Run test-disk-init-timer-activate-binding against a fresh default runtime.
The retained native/timercall-inputs.json also supplies the standalone
tests/test_disk_init_timercall_runtime_binding.py entry point with the linked
ELF64 and ELF32 image paths. Test reports record actual execution counts;
planned controls are not qualification evidence.
