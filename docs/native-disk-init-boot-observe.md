# Native HIA boot observation owner

The component exports `native_disk_init_boot_observe(view:mutbuf, event:u64,
value:u64) -> u64` using the existing
`hepta.hia.program.disjoint.v1` profile. The public ABI uses four machine words:
RDI pointer, RSI full-width length, RDX event and RCX value.

| Event | Exact view | Update | Result |
| --- | --- | --- | --- |
| 0 | 16 bytes | Increment the u64 at offset 0 with wrapping arithmetic; preserve the status at offset 8. The input value is ignored. | 0 |
| 1 | 16 bytes | Store the complete input value at offset 8; preserve the counter at offset 0. | The same full u64 input value |
| 2 | 512 bytes | Store the caller-supplied RSP value at offset 232; preserve all other 504 bytes. | 0 |

Every other event or event/length combination returns -22 represented as u64,
before any payload read or write. Both event and length comparisons use all
64 bits. No address is extracted from the view; the value is data and is never
dereferenced. The owner contains no imports or privileged operations.

## Runtime boundary

The intended runtime sites are the descriptor-construction count and status,
the pre-admission caller RSP publication, the loader-alias-retirement count and
status, and the timer-start count and status. Existing provider implementations
and their complete objects remain unchanged. Each count publication must finish
successfully before the caller reloads the original provider arguments.

The descriptor provider returns u32, so its caller must explicitly zero-extend
EAX into ECX before event 1. The retirement and timer providers return u64 and
require RAX-to-RCX transport without narrowing. Event 1 returns that value for
the original full-width fatal-status guard. The event 2 caller must capture
its own RSP into RCX before CALL and must not alter the stack in the argument
block. Event 0 callers supply zero in RCX even though the component ignores it.

The caller must own the complete accessible mutable view exclusively. The
qualified boot scope is one BSP with interrupts disabled and no reentrant or
concurrent observer of these records. Updates are bytewise HIA publications;
atomic updates and intermediate observation are not claimed. The compiler does
not establish physical provenance. Runtime admission must bind each original
root and exclude all active stacks.

This component owns record publication. It does not import or sequence the
privileged providers. It does not qualify a mode transition, scheduler,
interrupt delivery, user return, recovery protocol or a complete Linux kernel.

## Verification boundary

The component builder binds the source and ABI, validates the original locked
core and disjoint compiler qualifications, performs two identical compilations
with empty PATH, admits the actual one-object / one-record / zero-import graph
through the native prelink gate, links the same sealed object bytes, binds the
complete original native text, and measures the actual reachable native CFG.

The host qualification executes the original native object and source-compiled
normal-return controls against an independent byte oracle. Complete roots,
prefix/suffix guards, full-width values, wrapping counters, malformed
event/length pairs and inaccessible payload refusals are retained and replayed.
Host calls do not receive architectural or guest execution credit.

The measured component stack is a standalone bound. The actual 97-object boot
image must pass the unchanged complete boot, fault and syscall stack policies.
No predicted stack number is accepted, and the prior 480-byte policy margin
does not establish that a new image fits.

`runtime_qualified` remains false and full Linux acceptance remains HOLD until
the separately defined runtime gates pass; bounded runtime acceptance still
does not close the complete Linux source, ABI, architecture or workload ledger.
