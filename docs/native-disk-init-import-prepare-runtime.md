# Native disk-init import preparation runtime

The integration appends one ordinary HIA object to the authenticated 96-object
device-preparation predecessor. The resulting inventory has 97 native objects
and 26 assembly call sites. The original snapshot and resident-import providers
retain their native objects, arguments and full-width status guards.

## Component and call ordering

`native_disk_init_import_prepare(runtime:mutbuf512)->u64` uses the released
`hepta.hia.program.disjoint.v1` profile. It has read/write/trap effects and no
imports. A length other than exactly 512 returns `u64(-22)` before any content
read or write. For the exact length, it writes phase 4 at runtime offset 16,
increments the u64 import count at offset 56 with wrap, and returns zero. The
other 496 bytes remain unchanged. The component neither checks for an initial
phase 3 nor requires an initial zero count; its ordinary buffer contract also
supports repeated calls.

The production caller supplies the existing runtime pointer in RDI and the
complete length in RSI. Its 12-byte argument setup, five-byte CALL and nine-byte
full-u64 guard form an adjacent 26-byte span. That span begins immediately after
the original snapshot success guard. It ends at the unchanged 35-byte import
argument setup, which still selects the readonly 4194304-byte disk snapshot,
the readonly 107-byte import request and the mutable 9024-byte canonical state.
The original import CALL and full-u64 guard follow those arguments.

The three status checks preserve the existing failure order:

| Result | Import preparation | Resident import | Runtime observations |
| --- | --- | --- | --- |
| Snapshot refuses | Bypassed | Bypassed | Phase 3 and the old import count remain |
| Preparation refuses its public shape | Returns before content access | Bypassed | The existing phase and count remain |
| Preparation succeeds, import refuses | Completed once | Original refusal | Phase 4 and the incremented count remain |
| Both succeed | Completed once | Original success | The original init acquisition follows |

The exact-shape production call does not intentionally exercise the component
shape-refusal path. Its public shape behavior belongs to separate ordinary
component checks. The original stop coordinator retains the failing full-u64
status and reads the already published phase; this migration adds no fatal-path
write or special recovery branch.

Publication is sequential with one BSP and IF clear. The exclusive borrow must
cover the synchronous component call. No atomic multiword update or identical
intermediate instruction timing is claimed.

## Physical authority

The only new call argument is the existing 512-byte
`runtime_state == exec_fetch_context` root. Its end remains
`exec_fetch_context_end`, and it remains in the unique writable ELF PT_LOAD.
The physical binder excludes all four active stacks and every other resident
root from that authority. No allocation, larger aggregate or new resident root
is introduced.

The two modified ranges are `[16,24)` and `[56,64)`. The component preserves
`[0,16)`, `[24,56)` and `[64,512)`, including all private init-acquisition work.
The physical proof separately binds the original import provider's three
views. The runtime root is disjoint from the snapshot, import request and
canonical state, so the later original import does not acquire mutable runtime
authority. Readonly roots are rebound to their final ELF symbols when native
text grows; unchanged writable storage remains at its existing addresses.

## Native custody and metadata

The predecessor report has an exact path, byte length and SHA-256 identity.
All 96 preceding object paths and hashes remain in their original order, and
only the import-preparation caller is appended. Compiler identities and
qualifications are preserved. The twelve compiler profiles consist of eleven
top-level compiler roles plus the separate `timer.compilers.irq` identity and
its qualification; the timer's kernel entry repeats the top-level kernel
identity.

The new closed ordinary graph contains one object, one ABI record and zero
external relocations, within the existing gate capacity of 24. Ordinary graph
sizes gain one `[1]` entry. Both ELF encodings bind the complete new caller text
and verify that its text range is disjoint from every prior object.

No bootcall block is added. The complete `.hia.babi` section retains its three
ordered contributors at object indices 91, 92 and 93, with block offsets
0, 672 and 1664 and lengths 672, 992 and 992. The totals remain 2656 bytes,
eight records and five external calls. Every historical binder receives the
authenticated full 97-object input inventory through checked predecessor
prefixes. No compiler-locked input or privileged terminal is changed.

## Verification scope

The runtime binding check reads the original ELF pair, native objects and
captured source identities. It checks ordinary custody and physical contracts
and creates no changed executable image. Source inspection alone supplies no
native execution or guest qualification credit.

The ordinary guest observer continues to compare the complete diagnostic
prefix and private init-acquisition work. It records the final phase and
import count and retains the missing-second-file import refusal at phase 4.
An internal preparation call is inferred from those observations together
with the static handoff; it is not directly traced. The existing normal guest
cohort does not exercise a snapshot-provider refusal, and the report states
that limit explicitly.

Complete integration acceptance still requires the frozen 97-object build,
all four stack gates with unchanged capacities and the `3x+4096` rule,
historical bindings, ordinary host transport checks, actual guest campaigns
and exact source/image custody. Component or source-only results do not
qualify that complete campaign. General scheduling, SMP, the general driver
model and complete Linux semantics remain outside this migration.
Full-Linux acceptance remains `HOLD`.
