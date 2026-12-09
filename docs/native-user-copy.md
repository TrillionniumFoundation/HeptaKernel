# Bounded CPL0 faultable user copy

This source checkpoint introduces a separate HIA compiler profile and a two-entry
native module. Compiler self-host qualification has passed. The real guest fault
campaign is still pending at this checkpoint; no full syscall, process-ownership,
or Linux acceptance gate is closed by it.

`src/x86_user_copy.hepta` exports `native_user_copy(context, user, count, direction)`
and the raw IDT entry `native_pf_copy`. Direction zero reads user bytes into the
registered kernel stage, and direction one writes stage bytes to user memory.
The return value is the completed byte count. `UINT64_MAX` means admission was
refused before transfer. The bounded profile requires one BSP, interrupts disabled,
no nested active copy, at most 4096 bytes, and two registered 4096-byte user pages.

## Registration and ownership boundary

Boot must register a resident supervisor-only 256-byte context as IA32_GS_BASE.
The native entry compares the context address to that live MSR before its first
context load. GS selector zero and CR4.FSGSBASE clear exclude user- or GDT-selected
GS in this profile. This identity comparison does not prove general process
ownership: trusted boot owns the context, its immutable header, stage, stack, page
tables, and resident identity aliases throughout the transaction. Virtual disjointness
is checked; physical alias ownership and stability remain registration conditions.
The IDT uses an interrupt gate with IST zero. NMI, SMP, mixed entry, arbitrary
kernel callers, and concurrent address-space changes remain outside this scope.

All context fields are little-endian u64. Header fields remain immutable while
active. Every registered interval is page aligned except the context itself,
which is eight-byte aligned; intervals must be disjoint and lower canonical.

| Byte offset | Field |
|---|---|
| 0, 8 | Magic `0x3159504f43554b48`, version 1 |
| 16 | Exact CR3 |
| 24, 32 | User interval, exactly 8192 bytes |
| 40, 48 | Kernel stage interval, exactly 4096 bytes |
| 56, 64 | Resident copy-stack interval |
| 72, 80 | Read fault and fixup RIPs |
| 88, 96 | Write fault and fixup RIPs |
| 104 | Nonzero owner epoch |
| 112, 120 | Resident physical page-table identity-alias interval |
| 128, 136 | Active flag and armed owner epoch |
| 144, 152, 160, 168 | Direction, user start, requested count, completed count |
| 176, 184 | Original caller RFLAGS and accepted-fault flag |
| 192, 200, 208 | Accepted CR2, error code and raw-frame address |
| 216 | Armed CR4.SMAP bit |
| 224, 232, 240, 248 | Accepted original RIP, saved RFLAGS, saved RSP and fixup RIP |

The four registered code addresses must equal RIP-relative labels emitted in
the same immutable native object as both entries. The PF handler selects its
own linked fixup; it never jumps to an address merely because the context names it.

## Admission and native transfer

CR0.PE/PG/WP and EFER.LME/LMA/NXE must be set. CR4.PAE must be set;
LA57, PCIDE and FSGSBASE must be clear. Unrelated supported bits such as PGE are
not rejected. User-address addition is checked for overflow and canonicality.
Before arming, both touched pages are walked through registered table aliases:
all present levels must allow user access, upper levels must be present and use
4K leaves, and a present supervisor leaf is refused. A nonpresent leaf is allowed
to produce a real fault. This preflight covers the complete requested span before
any payload prefix is written. It does not reinterpret an upper-level U/S denial
as an ordinary absent user page.

Arming publishes the active flag last. A native byte load or store at the exact
direction-specific instruction supplies fault provenance. Read-copy stores the
stage byte only after the user load succeeds; write-copy publishes progress only
after the user store succeeds. CR0.WP keeps read-only user destinations protected.
When SMAP is enabled, STAC/CLAC bracket the user instruction; CLAC is conditional
on SMAP so CPUs without that feature do not execute it. Caller IF, DF and AC must
be clear; arithmetic flags and ID are preserved by the normal return path. Zero,
complete and accepted-fault returns clear the lease and restore caller flags.

The copy stack must already be resident before the first save. Admission reserves
at least 512 bytes beneath the saved caller frame for native PF capture. Bounds
checks within the handler cannot make its initial pushes safe on an unregistered
or unmapped stack; that is an explicit registration precondition.

## Raw PF contract

Capture is CR2, fifteen GPRs, error code, then the full RIP/CS/RFLAGS/RSP/SS
hardware frame, totaling 176 bytes. Both same-CPL stack alignments must be qualified
against real frames. The intended IST-zero relation is
`raw + 176 == align_down(saved_rsp, 16)`, not equality with unrounded RSP.
Different-stack IST rejection does not establish a universal IST-index detector.

Before publishing any observation or changing saved RIP, the handler checks the
live CPU mode, exact CR3, registered GS context, active lease and owner epoch,
fault-not-yet-accepted state, stack geometry, kernel selectors, RFLAGS and AC,
direction/error bits, progress bounds, exact current-byte CR2, live copy registers,
and immutable linked fault/fixup pair. Only P and W are allowed in the PF error
code. A refused recovery terminates at native UD2 with observation slots and the
captured frame unchanged. An accepted recovery records the fault, changes only
saved RIP, restores all fifteen GPRs, discards the error word, and executes native
IRETQ with the complete five-word hardware return frame. It performs no SWAPGS.

## Producer and remaining validation

`tools/hia_user_copy_overlay.py` authors Core HIA compiler source against the
unchanged pinned Hepta kernel checkout. Native successor compilers emit the copy,
capture, guard, label and return instructions; there is no C/FFI copy implementation,
target-assembler lowering, borrowed view of unmapped user memory, or object patch.
Independent GNU assembler snippets in bootstrap qualification are encoding oracles
only. The profile is locked separately in
`compatibility/hia-user-copy-toolchain-lock.json`; existing locks are unchanged.

The pending guest campaign must retain full zero/full/partial buffers and progress,
read-absent/write-absent/write-protected faults, both saved-RSP alignments, SMAP in
both directions, unchanged state on admission refusals, actual armed wrong-RIP,
wrong-CR3, wrong-CR2, inactive and replay/reentry controls, and full register/frame
comparison against independent CPU traces. Assembly boot, controlled fault stimuli,
and diagnostic observation remain a stated purity boundary. Test interposition
must be labeled separately from the direct native IDT path.
