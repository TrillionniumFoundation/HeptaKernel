# Actual physical 327-page lease plus domain-aware selected directory route

This independent BSP diagnostic executes the actual already-authored
default-off selected arm, including the original callback Observe and
Dispatch/Finish operations, through actual CPL3 SYSCALL Capture and return.
The production default and legacy callback remain unchanged. A dedicated
sentinel terminates the diagnostic; it is not a legacy syscall result.

## The actual provider mismatch

The original whole-call dispatcher used the single-owner HKUSR001 planner.
An actual combined PC guest was built using those original providers, with
complete linked text and original caller stack bounds. Real Multiboot/E820,
327-page claim, double-root retirement/activation, lease initialization,
physical read-only 4MiB ext2 snapshot, FD initialization/open under the actual
lease, and native syscall setup all returned zero (33 direct calls).
The first actual CPL3 directory call then acquired token 5 and correctly
failed closed: the legacy planner returned full -EIO, the dispatcher returned
3 (fatal reason 3), Observe count was 1, Finish count 0. The still-held token
5, original frame and real CPU halt were captured. The guarded default
route does not unlock a failed operation whose effects may be uncertain.

The actual domain uses HKDDOM01 owner-v2 and HKDVMC01/HKDVMS01 VM state.
The independent candidate therefore selects the existing domain-aware
planner, binds both actual initialized domain VM contexts to the original
paging configurations, and uses the new initial-domain physical transfer.
It never fabricates a legacy owner record or changes the old planner.

The new scalar Kernel-TLB transfer has the same six-register argument layout
as the original terminal. Its plan magic is HKDCP001. Eleven full original
functions, including plan geometry, byte copy, identity/parent checks and
mode checks, are byte-identical. The selected role indices and physical frame
offset are the domain's actual six initial frames, with real domain-window,
active CR3, six parent links, actual page-table leaf, physical identity,
generation and stable CR3 validation. The complete versioned current header,
zero anonymous ledger/banks, and generation-one state are checked before
transfer. Anonymous or dynamic state is explicitly **not supported** by this
candidate. A separate true physical VM publish and lease reference/epoch
lifecycle is necessary before that scope can be enabled.

Original planner shape/error order and original transfer errors are retained:
bad plan structure or magic is full -EINVAL; stale generation, PTE, or
frame ownership is full -EIO. The physical dispatcher continues to use its
original full 1,024-probe budget and original source.

## Actual qualification

The mixed final image has 35 complete native object texts, including 26
ordinary objects, 62 ordinary metadata records, 22 typed ordinary imports
and 40 unique typed ordinary exports. The four nonprivileged UserViews
imports bind to exact ordinary shapes, effects and register counts; the
new isolated scalar Kernel terminal is byte-bound. All native and fixture
texts are reconstructed at their final addresses with exactly the declared
relocations, and all ELF64/ELF32 allocated sections and load ranges match.
This does **not** claim that the entire 26-ordinary-object mixed graph fits
the original cap24 gate. The original separate subprofile prelink gates
remain distinct.

The unchanged complete boot stack bound is 63,904/65,536 bytes. The original
Capture callback plus actual transitive selected route requires 112,912
of 262,144 bytes (the original 3x plus 4096 policy). Both are computed from
the actual final linked binary; no prior stack number is transferred.
The original legacy-provider trial required 118,912 callback bytes.

Two traced PC/Q35 positive guests and two traced PC/Q35 negative-control
then positive guests each returned **80, 0, -EBADF** from three actual
user syscalls. The first returns the complete three directory records,
the second EOF with full-width RAX input 0x1000000d9, the third invalid FD.
Each actual user program stores only returned registers in its own mapped
data page. Observe counts four actual captures including the sentinel,
Finish counts three, and the actual free token reaches 16 after setup
and three selected routes. The original legacy-provider fixture object
and earlier positive fixture object were reassembled byte-identically
when the separately conditional control variant was added.

Each negative-control guest additionally executes four real privileged
transfer refusals with hardware execution-breakpoint observations:
1. Corrupted magic: -EINVAL.
2. Stale generation: -EIO.
3. Actual active user data PTE with removed RW bit: -EIO.
4. Actual foreign-domain data frame with matching altered live PTE and plan:
   -EIO, despite apparent physical address agreement.

Every refusal's complete actual stage, both physical target pages, actual
plan, two tables, protected domain prefixes, and held token 1 are observed.
The test restores exact original words before normal routing, verifies
the actual lease check, and completes the original positive sequence.
No debugger data writes occur. The first control attempt with an incorrect
test expectation of -EAGAIN for the pre-existing -EIO transfer status
was preserved as a failed diagnostic, not credited.

The independent saved reader reconstructs actual domains from the observed
boot record, original pool/owner/VM/cache contracts, independent ext2
fixture/record model, and domain-aware byte-planning relation. At each
actual captured input and returned frame it compares the complete 123040-byte
context, all 1,336,192 owner bytes, 3,200-byte rounded tail, physical guards,
six physical user pages, complete actual Capture frame, both actual table
images under allowed A/D additions, and protected lease state. Four traced
guests give 28 actual capture boundaries, 12 actual completed selected
syscalls, eight transfer-refusal boundaries and four saved replays, with
zero new guest/native calls during saved verification.

No default-route main switch, legacy VFS behavior, dynamic VM state,
broader directory transfer matrix, production authorization, hardware
fault recovery, SMP or full Linux completion is inferred. These remain HOLD.

Fresh re-qualification of the existing four-object domain-aware plan
subprofile used nine original-tool compiler processes and one actual cap24
gate. Its owner, paging, VM-state and planner object bytes all match the
four corresponding objects in the combined image exactly. This does not
substitute a four-object gate for the full mixed graph.
