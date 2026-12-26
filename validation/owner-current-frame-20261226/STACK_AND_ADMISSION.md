# Owner current-frame: admission and actual stack evidence

The complete 28-function owner implementation now has actual native object and
fixed linked-caller stack bounds. The original source, caller fixture, old raw
IRQ definition and old baseline checkers remain unchanged. These static proofs
do not assert a successful owner guest: the separate actual IRQ campaign found
that the old raw IRQ profile rejects hardware RF bit 16. A separately qualified
`kernel-rf` candidate is the next gate.

## Exact admission failures and repair boundary

The unchanged 95,522-byte source first failed the qualified native B3 compiler
with error **38**, offset **6635**, line **178**, function **f2**. A block
parameter redefined `srcslot`. The native compiler scopes definition names to
the entire function; descriptive identifiers themselves are supported.
The source contains 1,646 repeated definitions across 20 functions. This is
below the actual compiler capacities and is not a program-size rejection.

After the independently checked SSA-only derivation, native B3 reached error
**45**, offset **30778**, line **894**, function **f12**. An empty LF record
appears between a block declaration and its return. Four empty records require
the separate exact whitespace derivation. The final admitted input is 91,197
bytes, SHA256
`96ca08f63d9eac16ad67b7a625e0a7445c1bc4d967e97db8f2f34df3c9f3b299`.
The native compilation report independently retains derivation and repeated
compilation evidence. The two diagnostic reports here are unchanged copies of
the original native receipts; they retain their original remote paths.

The complete qualified owner object is 95,616 bytes, SHA256
`605b390c472448427269ddbadef2db9af6b5eb355357ce02a04cca3816dbc19a`.
Its 94,510-byte text is
`86bb7d4657497b01b530469d387a3f9a34c4721ed7c2cecc1055149e60b78a0f`.
It exports all 12 retained public functions, with no unresolved imports,
relocations or extra allocated state. The locked CLI compiler is unchanged
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.

## Actual stack results

The first column below includes the external CALL return address. Every native
bound follows the actual machine CALL graph, every supported stack allocation,
balanced frame return and exact CFG merge. The private analyzer admits only the
exact `f0 48 0f b1 0a` LOCK CMPXCHG encoding; it does not change the old analyzer.

| Entry or complete path | Maximum bytes | Allocation bytes | Unused allocation bytes |
|---|---:|---:|---:|
| Owner f19 initialization | 7,520 | 8,192 | 672 |
| Owner f21, external call only | 5,760 | — | — |
| Owner f26, external call only | 9,632 | — | — |
| Owner f27, external call only | 4,672 | — | — |
| Complete linked bootstrap | 7,520 | 8,192 | 672 |
| Timer EOI f4, external call only | 1,616 | — | — |
| Initial frame restore, external call only | 728 | — | — |
| Ordinary task IRQ and callback | 9,824 | 16,384 | 6,560 |
| Task diagnostic PUSH plus IRQ/alignment envelope | 9,840 | 16,384 | 6,544 |

The task allocation includes an eight-byte lower canary. The conservative
9,840-byte envelope leaves 6,536 bytes above that canary. The bootstrap has no
added capacity or reserve. These results do not import the separate disk-init
3× plus 4 KiB policy into this frozen owner caller.

The linked proof independently reads both ELF64 and ELF32 images, checks their
complete allocated bytes and load geometry, and binds all four complete native
object texts through every export. It applies all **197** retained caller
relocations and compares the resulting 4,188-byte caller text, multiboot and
read-only data with both loaded images. It also binds the exact **202-byte**
32-bit startup and **17-byte** 64-bit stack setup. The actual callback's three
pushes, four distinct native calls and balanced pops are analyzed from machine
bytes. The exact old 497-byte raw IRQ and original frame-restore sequence remain
separate fixed identities.

## Negative controls and fixture tests

Seven complete copied **actual owner/IRQ objects** pass negative controls:
missing export, noncanonical frame entry, missing LOCK, enlarged bootstrap and
task allocations, altered raw IRQ callback register and altered stack switch.
Mutant identities are refreshed before the intended machine or capacity gate.

Seven complete copied **actual linked images** pass controls: ELF32-only byte
corruption, physical load mismatch, changed stack32 establishment, missing
callback push, changed EOI target, missing provider and missing callback pop.
Where needed, both images and the retained observer object are changed together
so that the test reaches the stack/CFG gate rather than a stale hash mismatch.

Thirteen separate GNU assembly fixture tests pass, including the earlier seven
copied-object controls. They cover independent arithmetic, a balanced loop,
wrong CAS width/address, interior CALL/branch targets, recursion, unequal CFG
merges, a growing loop, saved-frame overwrite, unbalanced return and dynamic
RSP mutation. These small hand-written objects are **test fixtures**, never
qualified HIA implementation substitutes. No mutated object or image executes.

## Retained evidence and scope

`stack-publication.json` records exact original paths, bytes, SHA256 identities,
commands, code identities and unaltered publication copies. Reports retain the
actual source roots rather than rewriting paths to imply new executions.

The object report and linked report remain distinct. The linked check closes
the earlier caller/EOI/bootstrap sizing conditions for these exact images.
Native memory contracts, physical ownership, real IRQ provenance and frame
lifetime still need their independent gates. Nested faults, NMI, SMI and other
CPU stack use are outside this fixed synchronous proof. Every stack report
keeps `complete_runtime_stack_qualified: false` and whole-Linux acceptance HOLD.
The subsequent RF candidate must preserve and remain separately verifiable
from this old-profile evidence.
