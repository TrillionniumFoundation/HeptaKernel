# Bounded guest anonymous mappings

This recovery branch is work in progress. The native Core sources compile and
pass independent Core admission. The complete model, guarded-memory and real
CPL3/QEMU suites must pass against these exact recovered bytes before integration.
Historical results from the disconnected executor do not qualify this revision.
Full Linux acceptance remains HOLD.

The slice implements a single exclusively owned 64-page anonymous user window
at `0x40000000`. Supported calls use address hint zero, `PROT_READ|PROT_WRITE`,
`MAP_PRIVATE|MAP_ANONYMOUS` and offset zero. User pages are NX. Unsupported policy
is explicit `-EOPNOTSUPP`; the window limit is a bounded `-ENOMEM` resource limit.
The physical frames come from the real loader map through native HIA parsing,
discovery, initialization and the existing persistent multi-arena allocator.

The mapping ledger is 544 bytes: magic `HKVM0001`, version 1, nonzero generation,
64 slots, then 64 physical addresses. Zero denotes an unmapped slot. Nonzero
addresses are unique aligned pages in the admitted `[4 MiB,12 MiB)` window.
Admission never changes the ledger. A complete map/unmap transition validates
its expected generation and every proposed frame before writing any ledger byte.

The shadow builder validates both complete ledgers, the exact transition and all
512 old PTEs before writing the reserved inactive page. Existing A/D bits survive
unchanged entries. New entries carry present, user, writable and NX permissions.
Entries outside the 64-slot window must be exactly zero.

The privileged publisher requires IF=0, EFER.LMA/NXE, the actual CR3 and six
distinct aligned owned table pages below 4 MiB. It checks the complete parent
flags except hardware A, both complete leaf tables, physical ranges and aliases.
One compare-exchange publishes the new PDE; native same-root CR3 reload flushes
local nonglobal translations. It cannot return a refusal after a successful CAS.

The integration adapter will stage allocator and ledger changes, validate every
ledger frame against a disposable allocator clone, and zero newly allocated
frames before publishing. After successful CAS only prevalidated nonfaulting
copies of exclusively owned metadata may remain. This ordering requires one CPU,
no reentrant allocator access and trusted distinct mapped transport/storage.
It does not establish SMP, NMI reentrancy or crash-atomic publication.

Two dedicated PT pages, the image, all ledgers, PMM/staging/transport buffers and
stacks are reserved below the physical allocator lower bound. The guest observer
will bind their exact linked extents and retain supervisor kernel mappings.
Bootstrap, syscall register transport, composition and hardware observation
remain explicit assembly work; this bounded slice is not the complete Linux VM.
