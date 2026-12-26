# Synchronous stack bounds for the composed RF guests

The stack checker reuses the repository's native control-flow and caller
analyzers. It binds both loaded ELF images, every relocated caller byte,
all native provider texts, the RF dispatcher, the initial restore and the
exact linked stack extents. It treats the terminal guest's one-way stack
change separately. The CLI, stack64_top LEA and direct jump must match
their linked targets. The release tail jump adds no return address.

Run these commands with the output directories from the eighteen guest tests.

~~~sh
python3 tools/check_x86_owner_composed_stack.py \
  build/deferred-irq build/handoff-irq build/terminal-irq build/reuse-irq build/transition-irq build/pmm-irq build/discovery-irq build/context-irq build/regs-irq build/live-irq build/idt-irq build/apic-irq build/contract-irq build/result-irq build/quarantine-irq build/dispatch-irq build/gs-irq build/retained-irq
python3 tests/test_x86_owner_composed_stack.py \
  build/deferred-irq build/handoff-irq build/terminal-irq build/reuse-irq build/transition-irq build/pmm-irq build/discovery-irq build/context-irq build/regs-irq build/live-irq build/idt-irq build/apic-irq build/contract-irq build/result-irq build/quarantine-irq build/dispatch-irq build/gs-irq build/retained-irq
~~~

| Fixture | Native providers | Relocations | Reachable native instructions | Bootstrap | Ordinary IRQ | IRQ including diagnostic alignment |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Deferred observer | 5 | 182 | 11,209 | 7,520 | 9,824 | 9,840 |
| Handoff publication | 6 | 178 | 11,948 | 7,520 | 9,824 | 9,840 |
| Terminal retirement | 7 | 196 | 13,538 | 7,520 | 9,824 | 9,840 |
| Retained stack reuse | 8 | 215 | 15,231 | 7,520 | 9,824 | 9,840 |
| IRQ and lease transitions | 9 | 211 | 17,687 | 7,520 | 9,824 | 9,840 |
| PMM work page | 11 | 229 | 24,698 | 7,520 | 9,824 | 9,840 |
| PMM map discovery | 14 | 247 | 31,457 | 7,520 | 9,824 | 9,840 |
| Native initial contexts | 15 | 227 | 33,401 | 7,520 | 9,824 | 9,840 |
| Two-page register conversion | 16 | 248 | 35,779 | 7,520 | 9,824 | 9,840 |
| Temporary stack activation | 17 | 256 | 37,897 | 7,520 | 9,824 | 9,840 |
| IDT and GS setup | 20 | 267 | 40,525 | 7,520 | 9,824 | 9,840 |
| Native APIC and PIC preparation | 22 | 265 | 41,954 | 7,520 | 9,824 | 9,840 |
| HIA frame contract selection | 23 | 271 | 42,874 | 7,520 | 9,824 | 9,840 |
| HIA raw result and EOI publication | 24 | 272 | 43,936 | 7,520 | 9,824 | 9,840 |
| HIA tagged quarantine | 25 | 271 | 44,452 | 7,520 | 9,824 | 9,840 |
| Composed HIA IRQ driver | 20 | 237 | 44,998 | 7,520 | 12,320 | 12,336 |
| GS-derived HIA dispatch | 20 | 234 | 45,288 | 7,520 | 13,376 | 13,392 |
| Retained HIA dispatch | 19 | 226 | 46,072 | 7,520 | 13,376 | 13,392 |

Stack sizes are in bytes. The boot stack has 8,192 bytes and each task
stack has 16,384 bytes. The post-switch terminal calls on the independent
boot stack are sequential. Their bounds including return addresses are
1,584 for timer stop, 1,528 for the quiet check, 4,688 for retirement and
5,760 for lease release. The largest of these leaves 2,432 bytes.

In the reuse guest, the checker follows each side of the IRET and the
jump back to the independent control stack. Reacquisition and preparation
execute with IF clear. Preparation peaks at 6,048 bytes on the boot stack.
A job starts 160 bytes below the task stack top to preserve the old frame.
It calls the 4,672-byte current-frame check and the 2,736-byte accounting
gate sequentially. Its total peak including that frame is 4,832 bytes.
The guest replay checks both actual entry stacks and IF.

In the transition guest, the IRQ route, entry, capture and post-EOI calls
use at most 3,248, 4,848, 3,888 and 3,424 bytes respectively. The lease
closure on the control stack uses 4,000 bytes. These calls execute
sequentially, so the current maximum remains the 9,632-byte native owner
selection plus 192 bytes of frame and callback overhead.

The PMM guest calls the unchanged multi-arena allocator twice per job.
Both calls execute on the retained task stack with IF clear. Each uses
10,544 bytes, bringing the maximum including the retained frame to 10,704
bytes. The 8 KiB boot stack cannot accommodate that call. The checker
binds the allocator call sites to the job and verifies their return points.

The discovery guest also prepares the memory map, decodes its records
and initializes allocator metadata on the first job stack. The measured
bounds are 4,672, 5,120 and 9,904 bytes. All three calls finish before
page allocation, leaving the 10,704-byte maximum unchanged.

The initial context guest calls HIA to construct both task frames and the
supervisor continuation before registration. It publishes the initial
lease after registration. Those three sequential calls on the boot stack
use 4,704, 7,520 and 4,368 bytes respectively, leaving 672 bytes at peak.

The register conversion guest makes five allocator calls per job, including
a refused third allocation. Its map preparation uses 4,688 bytes. The
register construction, comparison and release check use 6,592, 6,672 and
6,336 bytes. All calls remain sequential on a task stack and below the
allocator maximum.

The temporary stack guest arms and scrubs the page from the retained stack,
using 4,192 and 5,216 bytes respectively. It switches between those calls
to inspect the converted frame. The lower 256 bytes of the page hold the
record and guards. The native check uses 2,320 of the upper 3,840 bytes
including its call return address. Each adjacent PUSHFQ and POP RCX pair
charges eight bytes and finishes before the next call. The decoder checks
the stack pointer save, both switches and the exact call site on each stack.

The IDT guest calls the native gate encoder twice on the initial control
stack, using 4,464 bytes for each call. Full table validation and publication
use 3,616 bytes. LIDT and GS publication use 1,048 and 2,336 bytes. The
checker binds all five call sites and checks for bypasses through LIDT or
WRMSR in the boot caller.

The APIC guest takes its hardware snapshot, masks both PICs and sets up
the stopped local timer in three more sequential calls. These consume
4,192, 968 and 2,992 bytes. No caller RDMSR or port I/O remains before
these calls finish.

The frame contract guest checks ownership and selects a bound immutable
record before every raw frame validation. It uses 3,616 bytes during IRQ
dispatch and 3,472 on each fresh job. The two records in both linked
images must match the actual stack tops, loop and end labels and task IDs.
The ordinary IRQ leaves 6,560 bytes and the diagnostic path leaves 6,544.

The IRQ result guest saves the frame selection and records EOI completion
in HIA. The respective charges of 3,392 and 3,008 bytes include each call
return address. Both calls use the existing 24-byte callback save area.
The worst path still runs through the lease selector.

The quarantine guest charges 3,472 bytes for one tagged refusal from
either IRQ callback, an off-stack control path or either retained job.
No gate is reachable while the temporary stack is active. The six separate
refusal binaries have individual caller and linked-text pins. Each has
the same peak bounds and call sites as the normal profile, modulo the
address shifts from differing argument setup.

The composed IRQ profile compiles the owner, transition, observation,
publication, result and contract code into a single HIA object with the
new dispatch function and the pinned APIC EOI body. The public dispatch
call uses 12,128 bytes including private calls. The RF frame, callback
return PC and its fixed 24-byte reservation bring the total to 12,320
bytes. The diagnostic bound is 12,336. This leaves 4,064 and 4,048 bytes
respectively. The other stack peaks remain unchanged. Seven separate dispatch refusal
images keep the same HIA provider and stack charges. Their caller and text
identities are pinned separately. They rejected 168 altered proof inputs.

The GS-derived callback receives just the captured frame address. The
wrapper reads GS and supplies context to the same private owner code.
The call now uses 13,184 bytes with the nested wrapper and leaves 3,008
bytes after the raw frame and callback reservation. The diagnostic
bound leaves 2,992 bytes. Bootstrap, control, retained work and temporary
stack peaks are unchanged.

The retained dispatch profile moves work admission, lease acquisition and
frame preparation into a single HIA call on the independent control stack.
This uses 7,392 bytes including the return PC, leaving 800 bytes. The HIA
entry call on each retained stack uses 5,616 bytes. The allocator still
determines the retained work peak of 10,704 bytes. The bootstrap, terminal,
IRQ and temporary stack peaks are unchanged. Six retained refusal callers
have independent pins and identical bounds. Their stack controls rejected
138 changed proof inputs.

The checker rejects different objects or linked text, including a changed
relocation placeholder overwritten during linking. One development control
found that relocated bytes alone could miss that change. Complete caller
object pins now cover those bytes. The eighteen normal profiles rejected all 353
changed copies of sources, objects and images. The six separate refusal
binaries rejected another 174 copies.

These bounds apply to the fixed linked code, mapped stable memory and one
BSP with ordinary timer admission. Synchronous trap sites terminate the
analysis. Arbitrary exceptions, NMI, SMI, concurrent writers, DMA, allocator
lifetime and the whole kernel remain outside these bounds.
