# Owner registration and exact epoch lease v1

Status: **UNEXECUTED SOURCE CANDIDATE**. This isolated file adds an actual CAS protocol and registration writer to the frozen owner capture source. It does not change the default callback, old owner mutators, capture v1, any VM, or any execution request.

## Implemented code

The new source preserves all eighteen functions of capture blob `7e45859998da3e1a2ae8106f4c6dc5a3f9cb71d0` byte for byte. The original f0–f4 remain exported. Three new exports are added:

| Entry | Inputs | Result and effect |
| --- | --- | --- |
| f19 | R80 address, epoch-cell address, owner-triad address, two stack tops | From the actual boot state, constructs the complete registration and returns free epoch2. Refusal returns0. |
| f21 | R80 address, exact expected epoch, operation0/1 | Acquires an even token or releases an odd token by exact CAS to expected+1. Returns that new token; returns0 on refusal. |
| f22 | R80 address, old owner generation, held epoch, current raw frame address, Q304 address, private output624 address | Requires the exact odd held token and calls unchanged f17. Returns the selected physical frame or0. It does not acquire/release the lease. |

Private f18 verifies complete address ranges; f20 verifies the concrete registration layout; f23 reads IF/APIC/CPU state; f24 excludes Q and output from complete stacks including guards. Only already existing HIA operations are used. The additional RFLAGS read is bound to full existing source `3e76d14d496895980845c247ed120e9af7d6719d`; this is source evidence, not new compiler or hardware execution.

## Resource producer and the actual old caller

The fixed caller is `tests/fixtures/x86_native_owner_dispatch.S`, blob `e0186c31a62bdd4698a7b7db7b11160d94a7f8d4`. Its BSS defines two 16384-byte stacks, each followed by an8-byte high guard. The first8 bytes of each stack also contain a guard. Its slot layout is exactly consecutive `task0_frame`, `task1_frame`, `active_task`, each8 bytes.

The new registration therefore derives slot1 as triad+8 and owner as triad+16. It fixes logical slot0/slot1 to0/1. Arbitrary supplied mappings are not silently accepted. The register constructor receives real pointer numbers, reads the actual slots with CAS, and writes actual R words with CAS. Numeric consistency does not authenticate who owns those addresses.

An actual owner must supply a unique resident80-byte R allocation and a distinct persistent8-byte epoch cell, both initially zero and never reset. These allocations do not already exist in the old caller. It must pass its linker-derived triad and actual stack tops, after the old caller has built both initial frames and set `task0_frame=0`, before the initial restore. f19 then requires active owner0, active slot0 empty, and target slot1 exactly top1−160. Initial frames are not synthesized or copied by f19.

No call has been inserted into the old fixture. Its successful old path still runs old f4, loads the selected slot's frame, runs f2, then publishes with f3. That exact ordering and all original aliases are preserved.

## Registration publication and failures

f19 first validates spans and complete reserved extents. R80, epoch8, triad24, and both complete stack ranges are pairwise disjoint. Each stack range is **[top−16384, top+8)**, not merely the old usable [top−16376, top) window. Stack tops are16-aligned, greater than16384, and at most2^30−8. Other addresses are8-aligned, nonzero, and complete below2^30.

After IF0/APIC/CPU0 checks and the zero/bootstrap preflight, f19 reserves the epoch with CAS0→1. It rechecks the owner/slots, writes nine payload words, rechecks epoch1, publishes R.magic last, and releases1→2. Every R write expects zero. The f19 success result is2 only after the final CAS and fence.

A late refusal keeps the exact partial state. No clearing, reset, retry loop, or reclamation is performed. Epoch1 cannot be used by normal acquisition or capture. If the final1→2 exchange fails because an external actor changed the cell, magic can already be present even though the function returned0. The actual caller must quarantine that failed initialization; magic alone does not certify success.

The earlier bce39 candidate used the old usable-stack extent and could allow an epoch to occupy a guard. It was never executed. Its full source and the exact guard correction are retained. New f24 also excludes Q/output from the entire guarded stack allocation.

## Non-reused epochs and exact release

Epoch states are:

- 0: fresh, only f19 may reserve it.
- 1: initializing; any post-reservation failure is retained.
- 2,4,…,18446744073709551612: free.
- 3,5,…,18446744073709551613: held.
- 18446744073709551614: permanently exhausted free.
- 18446744073709551615: never issued by this protocol.

f21 requires expected≥2, expected<18446744073709551614, operation in0/1, and expected parity equal to operation. Its CAS checks the complete64-bit expected word and writes expected+1. Thus no accepted transition wraps, acquisition never issues the maximumu64, and release requires the exact currently held token. Failed/stale compare-exchange never advances the cell.

Under the stated no-reset/no-external-write discipline, every successful transition is strictly increasing. A token from a previous hold can never match a later hold. A competing acquisition of the same free token has at most one winner. The token is not a secret, ownership proof, or protection from a caller that deliberately supplies or writes the current value.

The existing per-CPU lease also has a parity/no-wrap CAS, but its GS-bound callback/stack descriptor is a different resource. In e018, GS points at the8-byte irq_dispatch_slot, not the32-byte per-CPU lease descriptor. The page lock is bound to a slab/page pool and its own generation encoding. The workspace lease explicitly says it is not a transferable task lease. Ordinary default-pool records neither authenticate firmware nor create these two16 KiB stacks; the recorded stack role there is one4 KiB allocation. None is relabeled as task ownership.

## Transaction connection and remaining work

A cooperating real owner must acquire f21 before deriving the old generation or calling old f4. After old f4 and the actual slot load, it may invoke f22 with that same generation/current raw frame, stable Q and private zero624 output. The returned physical frame must match the already cached physical frame. B carries the held epoch and complete captured Q/raw bytes.

The existing pure plan, logical gate and IRQ bridge must be called as separate entry functions. f22 already reaches4 frames; it cannot be wrapped with another HIA caller. Its physical return is distinct from the logical image-frame return of the gate. The actual A1960 producer, stable same-transaction A/Q association, and physical source of the current IRQ frame are still external obligations.

Only after successful data checks may an actual owner follow the retained f2→f3 sequence. Existing f2 status13 denotes poisoned rollback; this candidate supplies no recovery or automatic lease release for it. The physical handoff safe point, release placement and frame lifetime through live terminal revalidation/IRET remain unimplemented. Releasing immediately because B.magic is present is invalid.

Old f0–f4 do not acquire this new lease. The CAS cell excludes only cooperating callers of this protocol. IF0 does not exclude NMI, another CPU, DMA, an old direct mutator, or a forged pointer. The finite reference retains a counterexample where an old owner write occurs after the last capture recheck while the lease remains held. Publication still succeeds, demonstrating the external exclusion requirement.

The old e018 fixture constructs kernel CS24/SS16 frames. It is not the user IRQ CS67/SS59 terminal contract. The default callback also retains its old1408-byte authority interface. No conversion, default connection, physical allocation, actual IRQ return, or resource release is claimed here.

## Static verification boundary

The new file is72496 bytes with25 functions. The whole original capture body is unchanged; new blocks have at most50 instructions, public inputs at most6 physical words, and block parameters at most9. Existing old f2:start has66 instructions and remains outside the new closures. No old VM limit was raised and this whole kernel-tlb file is not claimed ordinary-VM compatible.

Conservative expansion counts every block/branch and every complete callee, with the prior finite loop bounds:

| New entry | Instructions | Blocks | Frames |
| --- | ---: | ---: | ---: |
| f19 initialize | 583 | 118 | 3 |
| f21 exact step | 572 | 102 | 4 |
| f22 held capture | 6217 | 1584 | 4 |

The unchanged limits are65536 instructions,8192 blocks,4 frames,16 parameter words, and131072 source bytes. These are static upper bounds, not execution measurements.

The finite data set contains182 scenarios:87 initialization,65 exact-token step,30 held capture. It includes163 stable inputs,18 interference scenarios and1 explicit external-assumption counterexample. The independent stable specification uses full BigInt values and interval ordering; the event reference retains CAS effects and partial state. Immutable registration reads are coalesced, so it is not a HIA trace. Captures reuse the frozen pure capture reference, not the VM. No Python, HIA, VM, compiler, native, privileged, guest, or producer execution occurred.
