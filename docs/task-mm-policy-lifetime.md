# Task-bound MM policy metadata lifetime

## Qualification and purpose

This is an inactive HIA source component with deterministic source generation,
static name/type/CFG checks and a conditional source derivation. Its source is
`src/task_mm_policy_lifetime.hepta`, SHA256 `9d28b7565d246945355a14868d102bd81ca817feb31fd1511843ad0be40a0739`. There is no native compilation,
linking, subject call, library loading, guest execution or runtime activation in
this delivery. A separately recorded source-model check is not native execution
or a compiler/object correctness proof.

The component gives a bounded metadata association a private monotonic generation,
a complete expected-record comparison, and a retained tombstone. It uses the real
128-byte task-terminal ledger representation. It does not implement a current-task
or MM authority producer. The existing ledger itself requires authenticated,
exclusive external ownership; copying its bytes does not create that authority.

## Public interface

| Export | Complete roots in order | Machine words | Result |
| --- | --- | ---: | --- |
| `native_task_mm_policy_init` | proposed320 read; current352 mutable | 4 | u32 |
| `native_task_mm_policy_replace` | proposed320 read; expected352 read; current352 mutable | 6 | u32 |
| `native_task_mm_policy_invalidate` | expected352 read; current352 mutable | 4 | u32 |

The profile is `hepta.hia.program.link-views.v1`. Every export declares read, write and trap effects
(mask14). There are no external imports. The expected ABI metadata is HIALVW01
version1, contract1, three 320-byte export records after a 32-byte header: 992
bytes total. These are source ABI requirements, not an observation of a compiled
object. Internal source calls do not create external metadata call sites.

The fixed views lock permits at most six logical arguments and six register
words; a read or mutable view consumes two words. The pinned
`tools/hia_link_views_overlay.py` implements this in `view_signature`. This
component uses base offsets inside complete roots and requires no subview profile,
fourth external view, stack argument ABI or compiler-lock change.

All supplied roots must be honest, resident allocations of the declared size.
Read views may alias one another. The mutable current view must be disjoint from
every live argument and exclusively owned throughout the operation. Inputs remain
stable until return. The source checks lengths and bounded indices; it does not
authenticate pointers or detect arbitrary external aliasing.

## Representation

All words are little-endian u64. Proposed320 contains a complete canonical
ledger128 followed by payload192. Record352 is:

| Byte interval | Meaning |
| --- | --- |
| 0..7 | ASCII `HIAMPL01` format magic |
| 8..15 | Version1 |
| 16..23 | State1 live or state2 tombstone |
| 24..31 | Private association generation |
| 32..159 | Complete canonical task-terminal ledger128 |
| 160..351 | MM policy payload192 |

The only fresh target is all352 zero bytes. There is no reset, tombstone reuse or
rebind entry. The format magic is a discriminator, not a credential or default
authorization token.

Payload192 keeps the frozen payload builder's layout:

| Payload offset | Bytes | Meaning |
| ---: | ---: | --- |
| 0 | 48 | ELF accounting from the complete admitted image |
| 48 | 64 | Original brk state |
| 112 | 32 | DATA soft/hard and MEMLOCK soft/hard byte limits |
| 144 | 32 | Global, anonymous, heap generations and anonymous active index |
| 176 | 8 | Observed locked_vm page count |
| 184 | 8 | Observed default_locked encoding0 or1 |

The five copied payload format helpers are byte-identical to their frozen source.
They check representation and fixed geometry. They do not rerun complete ELF
admission or prove that any observation came from the current task/MM.
The original payload builder's complete ELF admission must be bound by a future
real producer to the same image and same guarded MM.

The format preserves real byte limits, including zero, UINT64_MAX and limits
below current usage, with unsigned soft<=hard. The brk absolute address ceiling
is a different field and unit. `locked_vm` is in pages; it is neither derived
from occupied heap pages nor filled with a default. No capability or authorized
Boolean is accepted.

## Transitions and refusal ordering

Initialization checks exact shapes, the canonical live-child ledger, payload
format, then all-zero current352. It copies all320 proposed bytes into
current[32:352], writes version1, state1 and generation1, and writes magic last.
Magic-last is an ordering detail under exclusive ownership, not an atomic
publication or memory-ordering protocol.

Replacement checks exact shapes, a canonical live expected record, every one
of its352 bytes against current, every proposed ledger byte against the saved
ledger, the new payload format, continuity, and generation headroom. Only then
does it copy320 bytes and write the successor private generation. A byte-identical
payload still consumes one private generation.

Invalidation checks exact shapes, a canonical live expected record, its complete
match with current, and generation headroom. It changes state to tombstone and
generation to old+1 while preserving the full ledger and payload. It does not
authenticate task exit or perform MM teardown.

All status-bearing refusals occur before the first target store. Under the stated
allocation, alias and stability preconditions, current352 remains byte-identical
on refusal. Writes are ordinary byte operations and are not atomic. A hardware
fault or violated external precondition is not a status-bearing refusal guarantee.

| u32 status | Meaning |
| ---: | --- |
| 0 | Metadata transition completed |
| 1 | Exact root shape refused |
| 2 | Proposed task ledger malformed or child not live |
| 3 | Initialization target has a nonzero byte |
| 4 | Expected record malformed or not live |
| 5 | Complete expected record stale, or proposed ledger changed |
| 6 | Private association generation exhausted |
| 7 | Proposed payload format refused |
| 8 | Bounded association continuity refused |

These are local component statuses. Zero is not a Linux syscall result, task
authorization or proof that physical mappings or permission changes occurred.

## Continuity within one bounded association

Replacement preserves every ELF accounting byte and the six fixed brk words at
offsets0,8,24,40,48,56. These are magic, version, minimum, absolute byte-address
ceiling and arena bounds. A changed image or MM requires real external
invalidation/lifetime handling and a new guarded producer; this interface cannot
silently rebind the record. Equality of ELF accounting48 is also not equality of
the complete image.

The new brk, global mapping, anonymous and heap epochs must not be smaller than
their saved values. Equal brk epoch additionally requires identical brk64. This
comes from the pinned brk decision/commit path: a changed byte break is refused
at maximum epoch, and a successful change writes the new current break and
successor epoch while retaining fixed geometry. Skipped observations may advance
an epoch by more than1.

The payload validator separately preserves the actual shared-v2 relationships:
global = anonymous + (heap - 1), with the unsigned overflow guard; active =
(anonymous - 1) & 1; heap<=brk epoch; heap generation1 requires the initial empty
break. There is no invented equality between heap and brk epochs. Byte-only brk
changes may advance the brk epoch while mapping generations remain unchanged.
Maximum epochs remain readable; mutation of the private association generation
at UINT64_MAX refuses before writes. Max-1 can transition once to Max.

The association generation, registry epoch, brk byte epoch and mapping
generations have different domains. Their monotonicity does not authenticate a
task, identify an MM, prove cross-root coherence, or provide a kernel lifetime
pin. Replaying an earlier full record fails only while the same exclusive
allocation is preserved and cannot be externally reset or reused.

## Reused real identity and source checks

The pinned `tw_ledger_valid` predicates and CFG are retained. The sole adaptation
adds a prefix parameter to view-carrying blocks and routes reads through prefix
offsets0 or32. The author mechanically reverses that transport and requires the
original function body byte-for-byte. Original `tw_read`, `tw_write` and
`tw_zero` are copied unchanged. The live child condition is checked explicitly;
the entire128-byte ledger, including registry epoch and both PID/incarnation
pairs, stays unchanged during replacement.

Generated source currently has 20 functions,
118 blocks, 710 value statements,
118 terminators, 145 local call sites
and 116 typed CFG edges. The author checks names/types,
call effects, public shape, nonrecursive calls, canonical LF text and the released
source capacities. A separate CFG dominance check requires every public
write-capable call to be in a commit block dominated by its validation chain.

These static checks support the manual source derivation. They do not execute
the HIA, prove the full HIA semantics, or qualify a native compiler or machine.
Expected loops scan352,128 or320 bytes with bounded unsigned indices; retained
word helpers use eight lanes with shift counts0..56. No raw address, allocation,
subview, external import or privileged opcode is emitted.

## Real producer work that remains

A real route must construct and authenticate task incarnation/current-frame to MM
binding, retain the MM lifetime, and hold one actual policy guard across capture
and use. It must read DATA and MEMLOCK limits, locked_vm and default lock state
from their genuine owner; tie ELF accounting to the actual admitted image; and
capture brk plus mapping generations from the same coherent state. None of those
facts may be inferred from this format magic, a pointer, a slot, a generation
number or guessed defaults.

The default32-byte disk-init process record has only terminal state, exit status,
terminating syscall and cleanup status. Its user-context descriptor supplies
machine/frame data with external authentication preconditions. Neither provides
the missing PID/incarnation/current-MM/limits authority binding.

A future snapshot consumer must compare the then-current complete live ledger
and association generation or exact record while holding that same lifetime and
synchronization guard. This component has no snapshot entry or synchronization
primitive. Exec, task-slot reuse and MM replacement require explicit producer and
invalidation edits. Actual physical ownership/PTE validation, permission checks,
live brk integration and the wider Linux system gates remain outside this source
milestone.

## Reproduction of source artifacts

Run `python3 -I -S -B tools/author_task_mm_policy_lifetime.py` to regenerate HIA,
ABI, conditional derivation and this document from pinned inputs. Add `--check`
to require exact existing bytes. Both modes perform ordinary Python source work
only. All13 dependencies are identity-checked and reread, and every output is
read back before a success receipt. No compiler, linker, native library, HIA
source interpreter, subject, prelink entry or guest is invoked.
