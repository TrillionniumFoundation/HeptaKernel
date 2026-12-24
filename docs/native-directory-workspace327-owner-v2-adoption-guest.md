# Actual 327-page adoption diagnostic with original native tools

The separate default-off candidate and existing default runtime are unchanged.
The earlier 13-object ordinary plus three Kernel objects checkpoint preserved
an early guest fixture that failed its static stack analysis. Its fixture,
layout and final text binding were restored from the exact published diagnostic
archive. An isolated original-Analyzer inverse adds only the full five-byte
LOCK CMPXCHG [RDX],RCX encoding; incorrect opcode, RBX and RSP addresses and RSP
mutation are rejected by actual decoded instruction tests.

A fresh exact native-tool build executed 33 compiler processes and one native
cap24 gate (13 ordinary, 33 ABI records, 13 rel32, 21 exports; three Kernel
objects); the original standalone stack bound 63808/65536 passed. Four actual
ELF64 / multiboot ELF32 image pairs were linked with complete original object
text and relocation accounting. Complete caller analysis retains the original
three-times-plus-4096 rule and 65536-byte stack.

The first real PC guest successfully reached both alias retirements, then
returned status 10 on first activation. The actual preserved dumps showed
four non-target protected words with hardware A/D additions relative to the
pre-retirement proposal. The privileged activation correctly requires the
before and candidate retained words be byte-equal. The caller therefore now
copies each before table from the exact validated phase-1 proposal snapshot,
not from the pre-retirement proposal. The HIA implementation and all gates
are untouched.

The corrected four cases x PC/Q35 = eight QEMU runs:
* Four normal and legal hardware-A/D cases: each executes 38 directly
  observed calls, including 16 privileged calls. Real Multiboot RAM
  admission, full 327-page claim, two actual-root alias retirements and
  two activations complete, then actual lease initialize and diagnostics.
* Four candidate corruption and wrong-active-root cases: each executes 19
  direct calls, one privileged refusal, without workspace activation or
  lease initialization. All untouched actual table words preserve the
  original allowed monotone hardware-A/D relation.

All 228 returns / 68 privileged returns were recorded by the guest.
The successful physical payload's 1,339,392 bytes (including 3,200-byte
tail) are scanned immediately after claim and after later diagnostics.
An independent observer compares the complete claim, mapping and retirement
records; checks both complete 3,072-word actual tables, all 327 canonical
leaves, absent alias/guard words, CR3 and token transitions, stale and
cross-root lease refusals, and exact final protected state. Physical guard
bytes and permanent DMA/device bytes are compared. Read-only QMP captures
the original Multiboot handoff as well as actual physical guest buffers.
Saved replay recomputes the independent byte checks; it executes no new
guest or native subject.

This is a separate BSP diagnostic with actual physical and CR3 transitions.
It is not a default-runtime adoption, public syscall integration, device
lifetime proof, SMP proof, or full Linux acceptance.

## Inactive-root corruption while the actual lease is held

Three additional cases x PC/Q35 = six real QEMU runs. The newly extended
assembly was independently reassembled for all four earlier case definitions;
all four relocatable object bytes match the already qualified objects.
The new cases corrupt one actual inactive bound root word while root 0 holds
token 1 (workspace first leaf, lower guard, first retired loader alias).
The exact original and changed values are recorded before invoking a real
lease check. Each check refuses full-width -EIO without changing token 1.
The caller restores the exact saved word before switching to the other root.
A fresh real check succeeds, the full remaining original lifecycle completes,
and the final actual tables, protected state, guards and payload match the
independent model. The new case observer replays the damaged word against
the independent lease relation rather than pretending the final undamaged
snapshot was the refusal input.

The new six guests each execute 40 observed direct returns (18 privileged).
The combined independent diagnostic scope is 14 real guests, 468 direct
returns, 176 privileged returns, and 14 saved observation replays. The maximum
complete caller requirement is 63904/65536 bytes; no stack bound was enlarged.
The original four candidate/refusal cases retain their original binary bytes.
