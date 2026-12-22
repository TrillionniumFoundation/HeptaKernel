# Actual-domain lease for the 327-page directory workspace

This is a separate privileged component. It does not change the original
256-page workspace or adopt the directory owner into the default task runtime.
The source is `src/directory_workspace327_lease.hepta`, authored by
`tools/author_directory_workspace327_lease.py`, with its exact contract in
`compatibility/directory-workspace327-lease-abi.json`.

The source uses the original `hepta.hia.program.kernel-tlb.v1` compiler.
Its 32 functions contain 23 new functions and nine complete helper inverses:
eight from the published 327-page activation component and the aligned store
helper from the original loader-alias retirement component. The author checks
the complete original files, complete function bodies, exact closed call
inventory, generated source and generated ABI. No compiler lock is changed.

## Interface and state

The only export is:

```text
f0(config_address, state_address, expected_token, operation) -> u64 status
```

All four arguments are full-width scalar values. Operation 0 initializes,
1 acquires, 2 checks the held token, and 3 releases. The return is a status;
the caller retains the expected token separately. Negative statuses use their
full unsigned 64-bit representation: EINVAL (-22), EBUSY (-16), EAGAIN (-11),
EIO (-5), and EOVERFLOW (-75).

The immutable configuration is 128 bytes. Its sixteen words contain the
HKD327C1 magic, version, resident end, two actual table roots, two immutable
reference addresses, claim-control address, workspace base and byte length,
logical owner length, two guard addresses, the bound state address, and two
reserved zero words.

The 256-byte state contains a 128-byte header followed by an exact 128-byte
configuration snapshot. Its header binds the HKD327L1 magic, version, state
size, workspace base and size, configuration address, 327 pages, two domains,
the token at byte 64, and seven reserved zero words. Thus config and state
mutually bind their addresses. The caller must establish one canonical
protected config/state pair for this physical workspace. These scalar
interfaces cannot prevent an otherwise privileged caller from cloning an
authority object.

Initialization requires expected_token = 0 and **every byte of the complete
256-byte state to be zero**. An initialized state is rejected even when its
token currently denotes a free epoch. Initialization writes the other header
words and complete configuration snapshot, fences, publishes the magic last,
and fences again. There is no reset operation. Reinitializing a free state
would revalidate stale tokens; it is deliberately refused.

## Complete numeric and mapping checks

The component checks these seven extents before the state transition:

| Region | Bytes | Alignment |
| --- | ---: | ---: |
| Configuration | 128 | 8 |
| State | 256 | 64 |
| Root 0 tables | 24,576 | 4,096 |
| Root 1 tables | 24,576 | 4,096 |
| Root 0 reference | 24,576 | 4,096 |
| Root 1 reference | 24,576 | 4,096 |
| Successful claim control and record | 24,640 | 8 |

Every interval lies in [0x400000, resident_end), resident_end is page aligned
and at most 0x5de000, and every one of the 21 interval pairs is disjoint.
Addition overflow is rejected. Numeric admission is separate from the
caller obligation to own and map these buffers and keep them away from
executable text and all active stacks.

Every operation requires IF clear and the original four-level paging, NX,
no-PCID, no-PGE mode. Actual CR3 must equal one of the two bound roots. The
component then checks the six parent links and every one of the 3,072 words
of **both** actual table images against the immutable admitted references.
Only the original monotone hardware accessed/dirty relation is accepted.
Each reference must contain the exact canonical supervisor RW/NX mapping of
all 327 workspace pages. Both guard words, 1567 and 1895, and all five retired
loader-alias words, 1552 through 1556, must be zero in each root. Actual CR3 is
read again after both table checks.

The successful claim header must equal these eight words:

```text
[3, 1, 1, 0, 1339392, 6422528, 1339392, 1]
```

The privileged entry does not repeat the ordinary RAM/claim-record-body
verifier. The caller must already have verified the complete admitted claim,
the complete new retirement graph, and the provenance of both immutable
reference images. A matching header alone does not establish physical RAM
ownership. Ordinary phase flags do not replace actual retirement and
activation execution.

## Packed token and exhaustion

A free token F is a multiple of four. Actual root 0 holds F|1; actual root 1
holds F|3. The actual CR3 selects the owner; the caller cannot pass a separate
domain number.

| Operation | Required expected token | Single atomic transition |
| --- | --- | --- |
| Acquire | Free F, low two bits zero | CAS(F, F|owner_bits) |
| Check | Held T with this actual root's owner bits | CAS(T, T) |
| Release | Held T with this actual root's owner bits | CAS(T, (T & ~3)+4) |

Acquisition permits F <= 18,446,744,073,709,551,608 (UINT64_MAX-7).
Check and release permit T <= 18,446,744,073,709,551,611
(UINT64_MAX-4). Consequently either domain can release the final valid
held token to the exhausted free token
18,446,744,073,709,551,612 (UINT64_MAX-3). That free token cannot be acquired
again. There is no arithmetic wrap and no separate owner-word publication.

A stale expected token, wrong actual root, corrupted mapping, damaged
configuration or claim header, invalid operation, and exhausted epoch all
return without clearing an existing held token. A failed cmpxchg also leaves
the current token intact. Failure to validate a damaged mapping is not an
implicit unlock.

## Payload and ownership scope

The lease never writes a page table, CR3, workspace payload, or workspace
tail. Apart from initialization of its fresh 256-byte state, its only write
is the aligned token at state+64.

The workspace remains [0x620000,0x767000), 1,339,392 bytes. It contains the
1,336,192-byte directory owner followed by the complete 3,200-byte rounded
tail. The initial claim zeroes all 327 pages once. Subsequent checks,
acquisitions and releases preserve all owner and tail bytes. Current copyout
fields remain in system[80000:80608]; this component does not move them.

Exclusive BSP authority must exclude concurrent SMP and NMI changes to the
protected config, state, references, claim and both tables throughout a
lease operation and throughout its protected directory work. IF clear alone
does not establish that exclusion. The caller retains its token until the
directory operation has completed. Default system and disk-image lifetimes,
current PIT/TLS scheduling, and the complete caller stack remain independent
integration obligations.

## Qualification recorded so far

The first diagnostic cohort used a privately copied original qualified
Kernel compiler, with its original loader and source/lock bindings checked
before and after both compilations. Two real HIA compiler processes produced
identical complete 26,320-byte ELF objects, SHA-256
48073b6c808cff5a55f010f6bae37e57e4d4ef4d660d31a9ed30452c0459a2e2.
The text is 25,671 bytes. The only exported symbol is f0, with no undefined
symbols or ELF relocations. This is COMPILED_UNLINKED, not privileged
execution or an executed lease qualification.

The independent Python model and source controls are in
`tests/directory_workspace327_lease_reference.py` and
`tests/test_author_directory_workspace327_lease.py`.
Four source/refusal tests and twelve model tests passed. They cover full
source and ABI mutation refusal, complete helper inverses, optimized-author
refusal, both domain transitions and final epochs, initialized-state reset
refusal, all 21 overlapping-region pairs, both guards and five aliases in
both roots, canonical references, permitted accessed/dirty changes,
configuration/address/claim damage, full-width arguments and hardware-state
refusals. Their synthetic model buffers are not an admitted boot or proof of
actual RAM ownership.

These sixteen tests execute no HIA compiler, native subject, privileged
entry or guest. The two earlier compiler invocations remain separately
counted. The source ABI intentionally records source-level scope; execution
credit belongs to a future immutable execution report, not a rewritten source
contract.

The next qualification must bind the new ordinary retirement graph, original
real alias retirement, both 327-page activations, this lease object, the full
new caller and stack proof, complete before/after tables, the full payload and
tail, and actual PC/Q35 observations. No prior 256-page receipt, old
65,200-byte standalone bound, or unrelated guest campaign supplies that
qualification.
