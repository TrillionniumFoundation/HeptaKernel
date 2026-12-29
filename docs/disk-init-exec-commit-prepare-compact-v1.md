# Ordinary compact exec preparation, version 1

This separately named HIA owner preserves the private packet ABI and operation order of `native_disk_init_exec_commit_prepare_v1`. It changes the sequencing function layout. The original version, its object, and its observations remain frozen.

The export is `native_disk_init_exec_commit_prepare_compact_v1(raw: readbuf, context: readbuf, packet: mutbuf) -> u64`, with exact lengths 160, 122880, and 390704 bytes. Raw and context remain read-only. The packet is caller-owned writable storage. All packet fields and error precedence follow the original ordinary owner.

## Why a separate owner is needed

The original preparation graph requires 64432 bytes under the existing policy: three times the entry-inclusive static peak plus a 4096-byte reserve, within an unchanged 65536-byte budget. Adding even a minimal HIA forwarding function measured 66832 bytes. The complete capture consumer with the original provider measured 67456 bytes and was rejected before any target call.

The compact version moves initialization and NONBLOCK begin into a helper that returns before planning. Separate helpers record plan and validator status and stage. The post-validation frame construction, NONBLOCK end, private binding checks, and final READY publication run in a returning finish helper. The main sequencing frame stays small across the deepest validation call.

Exactly 22 original helper functions remain byte-for-byte identical. The eleven downstream object files remain unchanged. The original qualified compiler, native ABI admission, complete object-to-linked-text/rel32 binding checks, and stack policy stay unchanged. This is a source-level HIA change and does not depend on tail-call elimination or a modified compiler.

The complete adapter-to-compact-preparation graph was statically measured at 64624 bytes, with an entry-inclusive peak of 20176 bytes. The remaining policy margin is 912 bytes, corresponding to 304 additional peak bytes under the same rule. This proof concerns this ordinary host entry. The production syscall stack needs its own complete proof.

## Observable sequencing

Shape refusal precedes every write. Valid shapes trigger the same packet clearing and full raw/context snapshots. Stage 1 precedes initial raw/process admission. Raw RAX is classified by its low 32 bits; its full 160-byte snapshot remains intact. NONBLOCK begin writes status at 96, then stage 2 and the saved begin state.

Planning writes status at 104 and advances to stage 3 only on zero. Full plan validation writes status at 112 and advances to stage 4 only on zero. Original begin, plan, validation, and end statuses are forwarded without narrowing. Frame status is widened from u32 exactly as before and nonzero becomes EIO. The same staged canonical bytes, epoch, inode identity, frame, and NONBLOCK state are checked before READY is written last.

Callers must consume a result only when the current return value is zero and the complete READY/header binding is valid. Shape errors can preserve old READY bytes. All post-admission failures preserve the original packet observations, including intermediate status and stage fields.

## Qualification scope

The companion campaign compares new ordinary calls against all 89 original saved guarded observations: 83 original cases, four retained ordinary provider variants, and two deliberately wrong caller controls. It reuses the frozen Python oracle, labeled same-original-oracle. Original observed bytes, new observed bytes, every resident guard, returns, order, lengths, and same-allocation reuse are retained separately. An expected value is never stored as a new observation.

The adapter composition is qualified separately with actual HIA capture using the existing C transport double. Neither owner publishes live pages, writes physical memory, switches CR3, runs a guest, nor adopts a default runtime. Linux syscall 59 and whole-kernel compatibility remain open beyond this ordinary private preparation scope.
