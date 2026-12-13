# Native PMM initialization and first user-memory claim

`native_disk_init_memory_start` coordinates the original arena PMM initializer
and six-page initial user-memory claim. The default disk runtime uses this coordinator for their
order, wrapping counters, and complete 64-bit status records. All four
original provider objects remain byte-identical. The active PMM source is
`src/disk_init_arena_pmm.hepta`.

The boot shim supplies the three resident views and checks the complete
64-bit return before paging. Component execution and guest qualification are
recorded separately. Whole-Linux acceptance remains **HOLD**.

## Three resident views

The ordinary disjoint ABI is `(readbuf, mutbuf, mutbuf) -> u64`, with read,
write, and trap effects. The three physically disjoint roots are immutable
boot work (16,384 bytes), memory (61,504 bytes), and counters (32 bytes).

| Memory region | Relative extent | Purpose |
| --- | --- | --- |
| Official metadata | `[0,4096)` | Original PMM metadata |
| Preserved gap | `[4096,36864)` | Existing adjacent state |
| PMM work | `[36864,49152)` | Original initializer work and receipt |
| Preserved paging header | `[49152,49216)` | Existing 64-byte header |
| Claim work | `[49216,61504)` | Original claim work and receipt |

Counter words are PMM count at byte 0, PMM status at byte 8, claim count at byte
16, and claim status at byte 24. Previous contents are not reset. These
aggregate views reuse existing storage. Exact linked-image address and
call-site checks bind the arguments, memory-admission guard, phase 2, complete
return status, and following paging counter in both ELF encodings.

## Ordering and refusal behavior

Wrong outer root lengths return full-width `-EINVAL` before writes or calls.
For admitted shapes, the coordinator increments the PMM count with unsigned
64-bit wrap and calls the original initializer. It ends the temporary loans,
stores the complete status, and returns immediately on any nonzero result,
preserving the claim count, status, and work.

After success, it increments the claim count and reborrows PMM work readonly,
with disjoint mutable official metadata and claim work. The original claim
owner stages six allocations before publishing its receipt. The coordinator
saves and returns the exact 64-bit result. It adds no zeroing, status remapping,
rollback, or extra one-shot rule.

Claim refusal retains successful PMM publication. Replay after success reaches
the original PMM one-shot refusal before the claim stage. Boot phase 2 and the
following paging/device sequence remain outside this bounded component.

## Native and host checks

The graph contains the new caller, original PMM owner, original claim owner,
discovery provider, and page allocator: five objects, ten ABI records, and
five external call relocations under the unchanged 24-object admission limit.
The builder independently recompiles all four providers twice, compares their
complete bytes with retained runtime objects, and binds source snapshots,
compiler qualifications, ABI records, gate buffers, and sealed linker inputs.

The host suite composes the independent PMM and claim models. Expected claim
state comes only from modeled PMM state, never from observed native metadata.
Fixtures cover contiguous and fragmented pools, boundary windows, firmware
rows, module exclusions, shortages, occupied receipts, refusal precedence,
outer shapes, and replay.

Late PMM refusals allow writes only to the original private scratch ranges.
Receipt, metadata, other roots, and gaps remain exact comparisons. Allowed
scratch bytes are retained but excluded from exact comparison totals.

A separate sealed link of the same caller with controlled providers checks
exact subview pointers and lengths, before-call counter timing, old status
preservation until return, both counter wraps, full-width statuses, and
skipping claim after PMM refusal. These calls are counted separately from
execution of the original provider graph.

Guard preservation is asserted during execution. The root trace retains
complete payload bytes but not guard bytes; independent payload replay does
not receive additional guard-replay credit.

## Runtime receipt storage

The 80-object native layer retains the preceding 79-object report by exact
path, size, and SHA-256. It hashes the same immutable byte buffer that it
parses, then runs the unchanged predecessor verifier. Every inherited field,
source binding, and object-prefix identity remains checked. The new layer
does not embed a second copy of the complete predecessor report or linked
binding. This bounds report growth without changing compiler or native-gate
limits. Seven refusal controls cover altered hashes, sizes, paths, counts,
object prefixes, inherited fields, and accidental duplicate embedding.
## Qualified default-runtime integration

The 80-object image retains all 79 complete ENOTTY predecessor objects and
adds the exact 4,070-byte caller already covered by the fresh 625-call host
qualification. That earlier host campaign is referenced, not counted again.
The runtime inventory binds 364 source inputs and snapshots. All 13 checked
existing physical symbols remain unchanged.

The same frozen image passed 22 new PC/Q35 boots and 924 completed syscall
returns: the 10-boot PMM matrix contributes 616 returns, and the 12-boot
default matrix contributes 308. The PMM matrix covers 16, 32, 64, and 96 MiB
on both boards, plus two 8 MiB admission refusals. Eight successful PMM
initializations publish 48 user-page allocations, including eight stack
pages. The two early refusals leave both provider counters and work zero.
The default matrix retains normal, missing-file, malformed-ELF, layout,
low-memory, and module-overlap coverage.

The complete linked-image stack proof covers all 80 native regions and keeps
the 20,032-byte synchronous maximum, 64,192-byte required capacity, and
65,536-byte configured stack. All 48 existing stack refusal controls and
seven new predecessor-receipt controls pass. These checks add no guest boots
or host coordinator-call credit.

The compact [runtime checkpoint](../validation/native-disk-init-memory-start-20261213/runtime.json)
records report and image hashes, bounded counts, source identity, and scope.
Original guest observations and complete build artifacts are retained in
verified private evidence capsules. General Linux acceptance, scheduling,
SMP, reclamation, and general memory-management equivalence remain unqualified.
