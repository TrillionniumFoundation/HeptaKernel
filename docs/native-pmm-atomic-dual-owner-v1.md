# Bounded two-zone atomic PMM owner candidate

The existing `src/pmm_dual_claim.hepta` remains unchanged. It requires external serialization and separately writes the bitmap and the free counts. This candidate changes the representation of the same **two eight-frame zones**, not the default allocator, to one aligned 64-bit word with occupancy, both counters, and an epoch. One x86-64 lock CMPXCHG commits all of these fields simultaneously. The old native HIA implementation and its original independent Python byte model are both executed as the sequential oracle.

## Candidate ABI and ownership

`f0(owner_address, owner_bytes, operation, physical_address) -> u64` is the ordinary x86-64 SysV scalar interface emitted by the locked kernel-tlb compiler. Its 32-byte, 8-byte-aligned owner consists of four little-endian machine words:

* word 0: bits 0–15 occupancy (zone 0 low byte), bits 16–19 zone-0 free count, bits 20–23 zone-1 free count, bits 24–63 monotonic 40-bit transition epoch;
* word 1: immutable physical base of zone 0;
* word 2: immutable physical base of zone 1;
* word 3: immutable reserved prefix counts (zone 0 low byte, zone 1 next byte), remaining bits zero.

The trusted caller creates the owner in valid resident memory, with pointer provenance, exclusive initialization/configuration, immutable base/reserve words while operations are active, and the exact initial free counts. The two ranges must be disjoint, 4-KiB aligned, eight pages each, end no higher than 2^52. A raw integer pointer cannot establish mapping provenance. An address is not an ownership credential: release requires the caller to own the still-live frame and ensure CPU/TLB/IOMMU/DMA quiescence. A stale address from an earlier allocation is not authenticated by this candidate. No hardware page scrub, crash isolation, or live Linux buddy/NUMA lifecycle is included.

Operation 0 claims the lowest free page in zone order and requires address argument zero. Operation 1 releases an eligible occupied, nonreserved physical address. Return bits 52–63 are status; the low 52 bits are physical address on success, otherwise zero. Status 0 is success (physical zero is valid), 2 invalid operation, 4 invalid owner/configuration/packed state, 5 exhausted allocation, 6 invalid release, 7 retryable contention, 8 epoch exhaustion. Validate envelope extent/alignment first, then request, immutable geometry/reserve, packed state/derived counters, and operation eligibility. A size/config/count mismatch refuses before mutating the owner. No-space and invalid release precede epoch exhaustion. No automatic epoch wrap/reset is permitted.

The 256-attempt CAS loop is bounded; a status-7 release leaves the live frame with its caller, which may retry the same request. A successful operation linearizes at its single successful CMPXCHG. Error status about availability or eligibility sees a single atomically read snapshot. Immutable config and externally guaranteed ownership are critical preconditions. The 40-bit epoch prevents the packed state from returning to an earlier CAS expectation before exhaustion; it is **not** a per-frame token. This is not a fairness or wait-free proof.

## Real qualification

```sh
python3 -I -S -B tests/pmm_atomic_dual_owner_v1_run.py \
  --kernel-compiler-dir "$KERNEL_COMPILER_DIR" \
  --core-compiler "$CORE_COMPILER" --output "$EVIDENCE"
```

Both programs compile twice with empty PATH, no undefined symbols or relocations, ordinary linked machine text byte-identical. The candidate has five exact decoded `lock cmpxchg QWORD PTR [rdx],rcx` sites (three immutable reads, packed snapshot, packed commit); only this exact encoding is treated as stack-neutral by the original stack-analysis technique. The actual native bound is 6,008 bytes; the retained three-nested-call-plus-reserve conservative requirement is 22,144/65,536, not a qualified 16-KiB production kernel stack. The raw native bound and the conservative stack policy are separate.

The original full 2,827-case regression is run unchanged. The new differential covers every 65,536 occupancy bitmap with both a claim and selected release, plus 1,024 seeded mixed-geometry/reserve cases across every release index and invalid addresses: 150,528 candidate HIA calls, 150,528 original HIA calls, 150,528 unchanged independent byte-model checks, with exact full projected original state, both counters, epoch and complete owner guards. Additional new shape/count/reserve/geometry/wrap/precedence controls run on the actual candidate.

A separate pthread monitor executes repeated synchronized and mixed allocation/release on the same real aligned owner. It independently records live claims, checks no duplicate simultaneous ownership, exact free masks, counters/epochs, immutable geometry and guards, and rejected double releases. It only retries actual status 7 on the same still-owned release; any other release failure aborts. The first monitor revision wrongly asserted every release must succeed immediately and failed during the mixed scenario; the return was not logged, so its specific status is unverified. The corrected monitor reports observed claim and release BUSY explicitly, not as successful operations. An independently compiled no-store mutant must falsely report success while leaving the whole owner and epoch unchanged; the original state comparison detects this actual false success.

Only this bounded owner experiment is qualified under the stated host contract. The legacy HIA default allocator remains unchanged. Production caller binding, full physical ownership authentication, epoch lifetime/recovery, real interrupt and SMP kernel call chains, general allocators and full Linux acceptance remain HOLD.
