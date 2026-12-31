# Poll-zero router: observed host stack entry gate

Status: **source preparation only**. No import, test, gate, compiler, decoder,
HIA target, guest or ref update was performed while authoring these files.
Root owns first execution. The original failed production qualification
remains FAIL; all old 122 frozen source files remain unchanged.

## Exact new sources

| File | Git blob | Bytes | SHA256 |
| --- | --- | ---: | --- |
| tests/x86_vfs_poll_zero_v1_host_stack_gate.py | 7eaa4907b5f7f1b1497c739499a2cdda5d72ddfe | 78559 | f9b52b0d960e28b5c55f63e078094afba70d6269f0e2a050068da0c8bf4f83a4 |
| tests/test_x86_vfs_poll_zero_v1_host_stack_gate.py | c8aa7d939545da02d369c8f1ff8bf20e52abd044 | 33684 | 7688ad6ec018bb457e59861532adc0a9888f1d00c43effff29ff700c2f7a045c |

Unexecuted prior helper drafts remain immutable:
bb72d6c30bab6a4302a972e5e7eb2a24119bdd8c and
2e6bf0a34bb3dce9afa51df15cdcc8f18b43549e.
The latter corrected the actual production memfd name. The current revision
also adds exact JSON types/shapes, primary and cleanup error retention,
cancellation evidence, and four negative preflight controls.

The unchanged caller provider is
tests/test_x86_vfs_poll_zero_v1_dispatch_native.py,
Git a1234a2471a07ee2a304748f4e88e3078c4aaa7b, 87647 bytes,
SHA256 0e12d19b00ef8bf02846fef5cce15a25b5935686ae393963aa03b88301c16603.
Its LinkedLibrary.__init__ calls
memfd_create("heptakernel-poll0-dispatch", ...), loads the sealed image,
binds native_linux_vfs_dispatch and checks complete loaded text.
The gate therefore requires the exact /memfd:heptakernel-poll0-dispatch
mapping name, optionally followed by " (deleted)". The generic UCS2
transport's different memfd name is not this production binding.

## Separate proof domains

The original primitive build rejected 65536 before any dispatcher fixture.
The actual original router body is 28568 bytes; the candidate is 28840.
The saved host bounds are therefore 89824 and 90640, using the existing
3 * (body_bytes + 8) + 4096 expression. These are the only public invoke
bounds accepted by this helper.

The separately retained default104 proof binds a real 262144-byte syscall
stack. Its original peak/required values are 56192/172672. The reviewed
conditional replacement adds 272 to relevant ancestors, yielding
56464/173488. This is saved kernel graph composition, not host-thread
evidence. The complete source-only review is
bcea658659fd7901ab48e400254a5c14bfa44bb4; its original extract is
3e82fd862f3d96bbf22b2a169470ee221f1dfe05.

This new gate observes the actual host thread at machine entry.
A successful receipt neither adopts/boots default104 nor substitutes for
the separate 85 candidate fixtures plus one original-router ENOSYS control.

## Interfaces and caller obligations

invoke(target_address, argv, owner_spans, required_bytes) executes one gate
and at most one unchanged target. argv is exactly six exact u64 integers;
physical SysV types remain pointer/u64/pointer/u64/pointer/u64 in
RDI, RSI, RDX, RCX, R8 and R9. No argument is rewritten.
owner_spans is a list of [low, high] pairs: three full ordinary allocations,
optionally followed by up to two complete sealed-library text spans.
The spans must be disjoint.

The caller retains the actual library and complete owners, continues its
existing loaded-byte/seal checks and binds target_address to the real export.
The helper changes no HIA, ABI, allocator, planner, compiler or linker.

verify_saved(receipt, *, target_address, argv, owner_spans, required_bytes)
is pure JSON verification with no file/proc/FFI operation. It reconstructs
the fixed machine template. SAVED_GATE_OBSERVATION_CONSISTENT means saved
evidence is consistent, not that another target ran.

Errors carry .receipt. GateRefusal requires target_entered=False;
unknown entry/return remains None in GateVerificationError.
A full-width zero result needs actual nonzero entry evidence and an
independently observed normal return.

## Fixed host ABI and actual mapped stack

Before each invoke, the pinned libc's pthread_self, pthread_getattr_np,
pthread_attr_getstack and pthread_attr_getguardsize supply the real current
thread range. Attributes are destroyed; actual gettid returns bracket the
snapshot. The accepted range intersects the pthread range with one actual
private RW, non-X /proc/self/maps mapping covering its top. Unmapped
potential extent, including a range inferred only from RLIMIT, adds no
headroom.

The three headers below are retained verbatim in the helper with their
original notices. The libc bytes are read and hashed at future runtime.

| Actual ordinary file | Bytes | SHA256 |
| --- | ---: | --- |
| /usr/include/x86_64-linux-gnu/bits/pthreadtypes.h | 3072 | c47d28c26504ebda1e15d82b9ae74d288c9d68e757c7f37456dc39b131131035 |
| /usr/include/x86_64-linux-gnu/bits/pthreadtypes-arch.h | 1838 | adf5a36ccf71cf7252c97627b133285f53d3d66b499838bb717845dcd8d93571 |
| /usr/include/x86_64-linux-gnu/bits/wordsize.h | 442 | 716d8459074e2a082d65a28192b32eddbfd7587348372395b1c283a723ae4c18 |
| /usr/lib/x86_64-linux-gnu/libc.so.6 | 2125328 | 18840a43bdeaf17ca5ff5d8f05c1faf72eba59697d0f272594fd35aa6d3a8e8a |

The actual declarations establish unsigned-long pthread_t and a
pthread_attr_t union with a byte array and long alignment member. The
x86-64 LP64 branch supplies 56 array bytes. Future runtime checks the
corresponding ctypes union as size 56/alignment 8, plus pointer/long size8.
No C probe was compiled or run.

Each of eight libc symbols must belong to an actual RX mapping with the
fixed libc inode/device. Selected stack, gate and target maps are retained
before/after, along with fixed file identities. Only /proc/self/maps is
read; there is no task/process enumeration or hidden-directory access.

## Machine entry

emit_gate is a fixed instruction template, not a general assembler.
Every instruction, immediate and branch displacement is represented in
the future saved listing. There is no CALL, PUSH, POP or RSP-writing
instruction. Only caller-clobbered RAX/R10/R11 and flags are used.

A fresh gate records RSP, saves the RCX argument in R10, issues raw syscall
186, restores RCX and reloads its trace pointer after R11 is clobbered.
It records actual TID and all six arguments, then checks in order:

1. Actual TID equals the pthread snapshot TID.
2. RSP modulo 16 equals 8.
3. low <= RSP and RSP + 8 <= high.
4. Unsigned RSP - low is at least the required bound.

Bounds precede subtraction, preventing unsigned-underflow headroom.
The positive margin must fit signed32; overflow is rejected, never
truncated. Admission writes the actual target, unchanged final RSP and
ADMITTED marker, then tail-jumps to that exact target. Its RET returns
directly to the original FFI caller.

Every refusal writes a decision/final RSP and returns the full u64
0xE11FFF00BAD00001 sentinel. No refusal reaches the target jump.
A nonzero prior decision branches immediately to REUSED.

SYSCALL register semantics and number186 are pinned to gregkh/linux
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d:
arch/x86/entry/entry_64.S blob
253f0a585927fe8b18519dd560eb4e702f8c893d and
arch/x86/entry/syscalls/syscall_64.tbl blob
d5b6045b0090cce8f4fe91d113b53d6b814fde45.

Trace ownership is 224 bytes: 64 bytes 0x4B, 96-byte initially-zero payload,
64 bytes 0xD3. Its twelve u64 words are initial RSP, entry/return RSP,
actual TID, available bytes, target, decision and the six arguments.
Complete before/after owners and canaries are checked.

The gate occupies a 4096-byte sealed memfd. It is written through the
descriptor, sealed with all four seals, and mapped only
PROT_READ|PROT_EXEC with MAP_SHARED. There is never a requested W+X
mapping. Complete padded file/loaded page bytes, seals and actual RX
mapping inode/device must agree before and after. Gate/trace spans
cannot alias retained owners or the actual target mapping.

## Independent negative preflight

preflight(output) requires an absent result directory, saves
output/report.json and returns the complete report. CLI
--preflight --output takes the same directory. There is no successful
probe target. Immediate target 1 must lie below the first mapping in the
actual validated, sorted /proc/self/maps observations.

| Control | Constants or retained state | Required decision |
| --- | --- | --- |
| A-wrong-tid | expected TID = actual TID + 1, actual stack | BAD_TID |
| B-impossible-aligned-span | bounds[1,10), actual TID | BAD_RANGE |
| C-insufficient-margin | actual bounds, required=span bytes+1 | BAD_MARGIN |
| D-retained-machine-reuse | actual A page and complete A after-owner, no reset | REUSED |

No RSP congruent to 8 modulo 16 has its eight-byte return span in [1,10).
C's positive signed32 margin exceeds every valid available value.
D branches before gettid. It retains A's old TID and argument words,
changing only its decision and actual return RSP; that old TID is not
another syscall observation.

Only a complete verified run uses schema
heptakernel.poll-zero-host-stack-preflight.v1 and status
HOST_GATE_PREFLIGHT_PASS. Counts derive from actual rows: four gate
attempts/returns, three new machine gettid returns, three RX pages,
zero HIA entries/returns. ADMITTED, unknown marker, wrong branch,
cancellation, missing return, changed owner or cleanup error fails.
Partial execution never receives a zero-HIA PASS.

verify_preflight(report_path) reads the report and its own bound helper
source only. It returns the complete validated report. The continuation
consumes this independent PASS without rerunning preflight; each later
positive invoke still measures its own actual entry.

## Failure accounting and scope

Gate attempt, machine target-entry marker and normal return are separate.
All-zero trace plus zero return is rejected. Full u64 values survive.
Exact JSON types reject bool/float numeric aliases; exact shapes reject
extra/missing evidence. Duplicate JSON keys and nonfinite numbers fail.

Each libc call records its name, actual arguments, attempt/return flags
and return value. A successful invoke has seven snapshot helper returns,
one mmap, one munmap and a separate raw machine gettid. A complete
negative preflight has the seven snapshot returns, three mmap and three
munmap returns. These are source expectations until actual execution.

Primary errors and individual cleanup failures are retained separately.
BaseException handling preserves cancellation and partial trace evidence.
pthread attribute destruction, unmapping and closing errors do not
replace the primary failure. Unknown entry stays unknown.
The outer driver owns separate audit, host journal and HIA attempt/return
binding; this helper fabricates no compiler/loader/target counts.

The scope is synchronous invocation with exclusive ownership of
libraries, owners and mappings. Async/nested entry, concurrent mapping
mutation, other hosts/ABIs and stack switching remain outside scope.
No stopped stream, guest, ref or old upload is affected.

## Prepared pure contract

The companion defines 28 methods, still unexecuted at source freeze.
Trace/owner/map/argument/return/refusal expectations are hand vectors.
The fixed emitter only supplies deterministic code identity; separate
checks cover critical opcodes, RCX preservation, branch displacements
and refusal RETs. Every saved numeric leaf is also replaced by bool
and float aliases to check strict rejection.

The contract blocks FFI construction/calls, library loads, native memory
access, host reads, memfd, fcntl, maps reads and host loading.
The Python one-shot fake and mocked file reads produce no native
observations. No HIA model or subject allocator creates expectations.

Primary background references:

- https://man7.org/linux/man-pages/man3/pthread_getattr_np.3.html
- https://man7.org/linux/man-pages/man3/pthread_attr_getstack.3.html
- https://man7.org/linux/man-pages/man3/pthread_attr_getguardsize.3.html
- https://gitlab.com/x86-psABIs/x86-64-ABI/-/blob/master/x86-64-ABI/low-level-sys-info.tex
