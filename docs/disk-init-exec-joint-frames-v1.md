# One lease for exec data and shadow page tables

The private owner in `src/disk_init_exec_joint_frames_v1.hepta` reserves eight
distinct PMM frames in one transaction: replacement stack, code, data0..3,
shadow user PD and shadow user PT. They share one authoritative receipt and
one complete official-metadata before/after transition. The three entries
provide reserve, pre-publication abort and ownership handoff.

This component accesses metadata and private work bytes. It does not construct
table contents, access physical frames, publish a parent pointer, reload CR3,
update the syscall frame or complete exec. The original six-frame owner,
binder, caller and their evidence remain unchanged.

## Actual paging constraint and roles

The author binds the complete original `src/disk_init_user_paging.hepta`
at Git blob `db550a7dc99d54b260ebb0a2ec1ed0500c80b4e2` and records its SHA-256.
Its actual paging_publish function places code at user PT slot 0, stack at
slot 2 and data at slots 4..7. User PD[0] names that PT; PDPT[1] names the PD.

Two new table pages therefore suffice for the bounded planned replacement
subtree [0x40000000,0x80000000): a new PD containing only slot 0 and a new PT
containing those six leaves. All other new entries can remain zero, including
the code gap, stack guard, heap leaves and anonymous-window PD slot 1.
Existing active user and anonymous tables are not private scratch.

The bootstrap shares its PDPT with the supervisor high mapping. A future
publisher must cover [0xffff800040000000,0xffff800080000000) as well.
The resource owner does not certify current physical root provenance, current
table contents, writable aliases, or a hardware publication operation.

| Lease index | PA offset | Arena offset | Role | Intended table use |
| --- | ---: | ---: | --- | --- |
| 0 | 128 | 192 | stack | PT[2], NX + 7 |
| 1 | 136 | 200 | code | PT[0], flags 5 |
| 2 | 144 | 208 | data0 | PT[4], NX + 7 |
| 3 | 152 | 216 | data1 | PT[5], NX + 7 |
| 4 | 160 | 224 | data2 | PT[6], NX + 7 |
| 5 | 168 | 232 | data3 | PT[7], NX + 7 |
| 6 | 176 | 240 | shadow user PD | future PDPT[1] target |
| 7 | 184 | 248 | shadow user PT | new PD[0] target |

All eight PAs are distinct, including every data/table pair. They can span
multiple arenas and need not be consecutive. The role is lease metadata:
the unchanged PMM still receives the original ordinary single-frame requests.

## Exact six-word ABI

Each export returns full-width u64 and uses the unchanged ordinary disjoint
profile. The only external import is original native_disk_init_pmm_pages.

    native_disk_init_exec_joint_reserve_v1(
        pool: readbuf12288, metadata: mutbuf4096, work: mutbuf20480
    ) -> u64
    native_disk_init_exec_joint_abort_v1(
        pool: readbuf12288, metadata: mutbuf4096, work: mutbuf20480
    ) -> u64
    native_disk_init_exec_joint_handoff_v1(
        pool: readbuf12288, metadata: readbuf4096, work: mutbuf20480
    ) -> u64

| Work region | Offset | Bytes |
| --- | ---: | ---: |
| Authoritative receipt | 0 | 256 |
| Private PMM request/reply | 256 / 288 | 32 / 24 |
| Current/previous metadata scratch | 320 / 4416 | 4096 each |
| Replay receipt | 8512 | 256 |
| Complete before/after snapshots | 12288 / 16384 | 4096 each |

The receipt is HKXJS001, version 1, count 8, page size 4096, purpose 4.
Phase at 96 is PRIVATE_READY=1 or TERMINAL_OWNED=2. Offsets 104,112,120 are
zero. The eight PAs occupy [128,192), and eight arena indices [192,256).
The former six-frame arena offset 176 is incompatible.

Wrong sizes return unsigned -22 with zero payload reads/writes. Reserve
requires all 256 receipt bytes zero. An occupied receipt returns -16 without
overwriting it. Abort and handoff accept only the original PRIVATE_READY
authority.

## One complete PMM transition

Reserve snapshots all 4096 current official metadata bytes, including old
allocations and a nonzero unused capacity tail. It uses the current query
result, not the initial pool free count. The original PMM performs one query,
eight single allocations and a final query in private metadata. Every
allocation must pass the original exact one-bit/free-count transition
checker and be distinct from all earlier pages.

Before official publication, the complete original official state must still
equal the before snapshot. Reserve then retains the after snapshot and
receipt, copies only the used official prefix, and writes READY last.
Partial allocation, exhaustion and provider corruption leave the official
metadata unchanged and publish no authoritative lease.

Abort first compares all official bytes to the retained after snapshot.
An early mismatch returns -16 without work writes. It replays the complete
eight-frame transition from before, checks the full receipt, full replayed
after and current official state, and only then revokes READY and restores
the used prefix. On a late refusal, official bytes, authoritative receipt and
both snapshots remain intact; private replay scratch may change.

Handoff performs the same complete verification. Metadata is read-only.
Its only authoritative write changes phase to 2, transferring all eight
frames and the unique lease together. Afterwards reserve, abort and repeated
handoff all refuse the same authority without releasing or overwriting it.

| Status | Meaning |
| --- | --- |
| 0 | Requested reserve, abort or ownership handoff completed |
| unsigned -22 | Wrong root shape or admitted-pool contract |
| unsigned -16 | Occupied/non-private receipt or stale official-after |
| unsigned -12 | Reserve cannot obtain all eight frames |
| unsigned -5 | Provider transition, replay or lease corruption |

Independent data and shadow leases cannot replace this transition. A second
reservation changes complete official metadata, so the first handoff cannot
match its after snapshot. LIFO abort does not make independent handoffs
composable. This owner reserves the complete set at once.

## Exact derivation

The parent is the complete six-frame HIA source at SHA-256
d87037126a07480dcf421fa51503a9de2ff29073f4180a66058d2e0cde2a6b80.
The author changes only three export names, the private xr_ to xj_ prefix,
four receipt-magic constants, and six stage constants: capacity/loop/decrement/
count 6 to 8, arena base 8688 to 8704, and purpose 3 to 4.

Reversing those changes must reconstruct the entire parent byte-for-byte.
All 14 original claim helpers also inverse exactly to their um_ functions.
PMM source remains
d54243169f450fcec9ebb4dc374a20a8c2ff31cdff49ec654c249786dbf7625c.
The graph retains all 20 functions, original loan intervals, current geometry,
full snapshot checks, errors and publication order. No unreachable blocks
are introduced.

## Caller and terminal obligations

The pool and current official metadata need actual caller-authenticated
provenance. Roots must be stable, resident and disjoint. One exclusive
nonreentrant interval must run from reserve through abort or terminal
completion, excluding other PMM consumers, DMA and asynchronous mutators.
Equality of copied byte buffers does not establish those properties.

Work is the only authoritative lease. Copies are comparison data and must
never be consumed again. Phase 2 does not globally revoke detached phase-1
copies. The source tests deliberately demonstrate that an out-of-contract
copy can still be consumed; global copy revocation is explicitly unclaimed.

Before abort, no CPU/DMA mapping or page-table walk may use any new frame,
and private materialization aliases must be retired. After handoff, the
terminal owns both pre-publication failure cleanup and post-publication
data/table lifetime. This reserve layer cannot free TERMINAL_OWNED frames.

A future consumer must construct and verify both complete table pages,
associate their bytes with the actual shadow PAs, bind the real current root,
and qualify publication and TLB sequencing across both shared mappings.
It must separately settle old initial frames, anonymous/heap books and frames,
the live context and syscall frame. No old resource is released here.

Prepared after-context cannot be copied wholesale over a context whose PMM
now includes new reservations. A separate current-call transition must
preserve current allocator state while publishing only admitted FD/OFD, pin
and NONBLOCK changes. The existing six-frame binder/context gate cannot
accept this different magic/count/purpose without an explicit new consumer.

## Reproduction and evidence scope

    python3 -I -S -B tools/author_disk_init_exec_joint_frames_v1.py --check
    python3 -I -S -B tests/test_disk_init_exec_joint_frames_source_v1.py \
      --output /fresh/joint-frames-source-data

The closed interpreter executes actual owner and original PMM source on
Python-owned bytes. It retains complete roots, each PMM request/reply/state
before and after, source-control bytes and publication-write ordering.
Original PMM execution is distinguished from deliberately injected refusal
outputs. Synthetic fixtures establish no firmware or hardware provenance.

The original failed all-zero-arena negative control is retained. Its later
multi-arena fixture exposes the intentionally shifted arena array without
changing HIA. An unrelated unobserved launcher attempt is retained with its
explicit fence; it is not counted as a successful source run.

Static compilation/link/stack qualification is separate. The old six-frame
two-object bound and old 21-object caller bound do not transfer automatically.
The source ABI retains combined graph UNQUALIFIED; no default entry, privilege
allowlist or stack budget changes. New native-subject and guest calls remain
zero. Full Linux acceptance remains HOLD.
