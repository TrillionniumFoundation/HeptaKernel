# Native HIA successful memory-admission publication

The versioned `native_disk_init_memory_commit` owner delegates the complete
memory-admission operation to the unchanged HIA `native_disk_init_memory_admit`.
It then publishes phase 2 only when the original function returns the complete
64-bit value zero. The original status is returned without remapping.

The production bootstrap currently performs this publication with `PHASE 2`
immediately after the memory-admission success guard. This component supplies
the HIA owner for that real startup state transition. Runtime installation
requires a separately bound bootstrap and final images.

## Exact sequencing

The new owner accepts the same three views as the original admission function:
read-only low memory, read-only extra memory, and mutable startup storage.
It passes their original addresses and full lengths to the existing function.
The original function still owns shape rejection, phase 1, the wrapping call
counter, request copy, memory-map admission, complete status publication and
all provider refusal effects.

After a zero return, the new owner writes exactly eight bytes at
`startup[48:56]`, publishing the little-endian u64 value 2. Every other byte
remains as the original function produced it. A nonzero return causes no
additional write. A status whose low 32 bits are zero remains a nonzero
failure when its upper bits are set.

There is no added prevalidation or rollback. A short view is rejected by the
unchanged original entry before its first write. Both read-only roots and the
complete mutable root remain observable in the component tests.

## Native composition

The ordinary graph contains the original five objects plus this new object.
The original four memory providers and admission caller keep their complete
source, text and ABI identities. The six-object prelink checks the full
eleven-record interface and five external calls before linking.

Host qualification must include real E820 success and refusal cases with the
independent interval oracle, complete guarded roots, repeated admission,
full-width sizes, and counter wrap. Controlled lower-provider returns check
zero and nonzero 64-bit values while retaining the real old admission caller.
Separate incorrect compiled owners exercise premature or missing publication,
wrong offsets and phases, and truncated return/decision values.

This document specifies the component contract. Actual execution counts and
retained evidence belong to the resulting native report. Composition by itself
does not establish a guest result. Whole-Linux acceptance remains `HOLD`.
