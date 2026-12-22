# 327-page adoption and lease implementation plan

This is a new, separate component scope. Published R3, original 256-page paths,
the latest PIT/TLS authority, and their receipts remain unchanged.

## Completed separate retirement proposal

The new HIA source is 31,621 bytes, SHA256
551d9b3dedf0aa4c4fc5ac272ca5cb67cd0fa6a114e6f600621d14c2c7e66b55.
All 30 functions invert to the complete pinned original. Eight literal edits
are confined to four functions: input magic, candidate upper bound, record
magic in two locations, payload end, rounded length, page count, and upper
guard index. The 256-byte record header and snapshot offsets remain unchanged.

Ten source/refusal tests passed. The original qualified Disjoint compiler
performed two real compilations with identical 28,200-byte output
0927e4c0a20dd65e7510c6367ada1ad1832550c1ce7a1b7d3625e336e79d00a1.
The four typed records and one rel32 import match the new interface. This is
COMPILED_UNLINKED_NOT_EXECUTED: no gate, subject, privileged entry, or guest.

## Ordered actual adoption

1. With exclusive boot authority, invoke the exact 327-page claim and retain
   its complete successful control and RAM record. Initial claim zeroes all
   1,339,392 bytes. There is no later implicit payload clearing.
2. Bind both original task CR3 roots and their complete initial tables.
3. Select each actual root and execute the original qualified loader-alias
   retirement entry. It still validates the initial uninstalled table shape.
   Both roots must lose words 1552 through 1556 before workspace installation.
4. Capture both complete retired tables and combine them with the admitted
   new mapping record. Run the new check/prepare/validate graph. Its phase
   fields are ordinary data and do not replace the actual retirement trace.
5. Copy each validated before/candidate table into its own aligned protected
   resident buffer. Select each root and invoke the exact 327 activation.
   Observe success, actual CR3, both complete installed tables, guards and
   removed aliases, including permitted accessed/dirty changes.
6. Initialize and use the separate actual-domain lease described below.
   The new caller and privileged stacks get their own measured proof. The
   prior standalone 65,200-byte bound is not inherited.

## Planned privileged lease interface

The dedicated Kernel-TLB source will export one entry:
f0(config_address, state_address, expected_token, operation) -> u64.
All four arguments are scalars. Operation 0 initializes, 1 acquires, 2 checks,
3 releases. Return values are status values, not lease tokens. The token lives
in one aligned atomic 64-bit word in protected resident state.

The immutable 128-byte configuration binds two actual roots, two complete
admitted post-activation reference images, the successful 24,640-byte claim
control, resident end, full workspace range and guards. The proposed 256-byte
state holds an immutable header, the one atomic token, reserved zeros, and an
exact 128-byte configuration snapshot. Neither allocation is in the directory
payload. Every extent is aligned, within [0x400000, resident_end), bounded by
0x5df000, and pairwise disjoint. Tables/references each require 24,576 bytes.

Every operation requires IF clear and the original four-level, NX, no-PCID,
no-global-page mode. Actual CR3 must equal one of the two bound roots. Before
granting or ending use, the implementation compares all 3072 words of both
actual tables against their admitted protected references, allows only the
original monotone accessed/dirty relation, checks the six parent links, all
327 canonical supervisor RW/NX workspace leaves, both zero guard words and
all five zero loader-alias words. It checks the successful claim header and
the exact configuration snapshot. Reference provenance remains a caller
precondition established by the preceding complete ordinary/native chain.

The atomic token encodes a monotonically increasing epoch and current root:
a free token is a multiple of four; root 0 acquires free+1 and root 1 acquires
free+3. Release advances to the next multiple of four. Acquire/check/release
require the caller's exact expected value and actual CR3's matching owner bit.
Acquisition refuses at the final epoch; arithmetic never wraps. No multiword
owner publication is needed. Mapping or state damage refuses without unlocking
a held lease. Exclusive BSP authority still excludes concurrent SMP and NMI
mutation of the protected inputs; an IF check alone is not claimed to do that.

The lease never writes workspace bytes. This preserves the 1,336,192-byte
owner, all current transaction fields, and the entire 3,200-byte rounded tail.
The latest copyout integration uses system[80000:80608]; this plan does not
require moving those fields into the workspace tail.

## New evidence required

The new retirement closed graph needs fresh exact-source objects, original
typed gate, full static text/rel32 binding and a fresh stack proof. If the
original owner makes the additional caller exceed the unchanged bound, the
already published owner-v2 alternative must be selected explicitly, rebuilt
and checked as a new graph; no R3 receipt is reused as a qualification.

The privileged guest must show both real retirements, both activations, actual
domain lease acquisition/check/release, stale-token and cross-root refusals,
mapping/guard/alias damage controls, unchanged payload/tail canaries, and
zero-page initialization before retain. PC and Q35 executions and saved
observation replay remain separate counts. No default syscall or full Linux
acceptance follows from a bounded component campaign.
