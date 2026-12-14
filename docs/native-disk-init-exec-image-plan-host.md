# Private executable-image plan: ordinary host qualification

This campaign qualifies the ordinary private materialization boundary in
[the component contract](native-disk-init-exec-image-plan.md). It does not
route syscall 59, replace a running image, capture user pointers, allocate
physical pages, change mappings, publish descriptors, or transfer a return
frame. A completed private plan is not a live executable.

## Reused graph and the supported file subset

The production graph contains seven complete ordinary objects, 16 ABI
records, and ten external relocations, admitted by the unchanged capacity-24
native gate. It contains the new prepare/validate owner and six original
objects: the private FD-plan owner, its descriptor-close provider, ELF
metadata admission, the existing fixed-layout policy, five-page
materialization, and page fill. Both exports share the caller's whole native
text. Every original provider keeps its complete object identity.

The input is a 48-byte request followed by the complete 9,024-byte canonical
snapshot. The private plan is 43,752 bytes; validation additionally borrows
an independent 43,752-byte writable workspace. Read-only inputs remain
unchanged on every production return.

The source file must be exactly 4,096 bytes. The preserved layout policy
admits one code page at 0x40000000 and four data pages at 0x40004000. Its
second segment starts at file offset 4,096, so the admitted 4,096-byte file
has no data-file payload: all four data pages are BSS. This is an explicit
subset, not general ELF support. The plan contains metadata and a request
for the existing user stack at 0x40002000; it does not construct argv/envp,
an auxiliary-vector stack, PMM ownership, page tables, or a live frame.

## Independent oracle and complete terminal observations

The Python image oracle composes the already independent FD-table,
ELF-admission, page-plan and page-fill models. Its fixed-layout predicate,
top-level sequencing, plan geometry, diagnostics, header publication and
complete validation comparison are independently written in the host test.
It does not evaluate or translate the new HIA implementation.

Each ordinary call uses separate allocated roots. The full declared extent
is backed even when its declared length is intentionally wrong. Tests use
lengths 0, 1, N-1, N+1 and N+8 with sufficient allocation; none supplies an
invalid pointer, protected page, missing allocation, or huge fictitious
extent. Every allocation has 64-byte prefix and suffix guards. Extra
allocated bytes beyond an exact declared root are compared too.

Before entry, the harness appends an attempt record. After normal return,
it stores the complete guarded roots before asserting the oracle result.
The return value is compared at full 64-bit width. Read-only input and
candidate plan bytes must remain unchanged. The compressed archive and
attempt journal are independently replayed from the saved seed with zero
additional native calls.

The 512 prepare/validate matrix pairs pass the actual prepared allocations
to validate without a host reset. Eight additional four-call histories
reuse actual roots through prepare, repeated prepare, validate and repeated
validate. The replay checks both address identity and the preceding
terminal bytes. These observations prove ordinary same-allocation
composition; they do not prove exclusive ownership or concurrent freshness.

## Required inventory

The inventory is deterministic for a saved 32-byte seed and includes
**3,336 native owner entries**:

| Graph or role | Entries |
| --- | ---: |
| Original seven-object campaign | 3,253 |
| Original graph witnesses for source controls | 32 |
| Separately compiled caller controls | 32 |
| Separately compiled provider fixtures | 19 |
| Total | 3,336 |

The 3,253 campaign calls include:

- Both candidate inodes across all 256 descriptor CLOEXEC masks, rotating
  alias layouts, code sizes, active pins, inode epochs and full-width exec
  epochs; every prepare is followed by validation of its actual result.
- Complete FD/OFD graph and executable-pin errors, request and epoch errors,
  writer-before-CLOEXEC ordering, affected-generation headroom and exact
  file-size admission.
- Every byte of the initial 176-byte ELF and program-header region, plus
  full-width entry, offset and segment-geometry boundaries.
- All 1,134 words of the original 9,072-byte input as independent freshness
  changes, including both complete inode file extents and the final pin.
- All 512 words of the saved candidate file, every private header word,
  staged FD/OFD metadata, complete descriptor-release packet, metadata,
  stack request, scratch, envelope prefix, every page's boundaries and the
  complete 488-byte page workspace.
- Fully allocated shape refusals, extra-allocation tails, repeated calls,
  and a shape-valid preparation refusal starting from an old READY plan.

## Caller controls and provider fixtures

The 32 caller controls are separately authored HIA programs. Each is
compiled twice with the same released compiler and admitted with the six
unchanged providers. They change bounded length checks, candidate
selection/copy, diagnostics, provider-result handling, header values,
freshness coverage or complete-plan comparison. Every control has an
original-graph witness and must return normally with an oracle-visible
difference. The control inputs and all borrowed regions remain fully
allocated. The candidate's last file byte in each control witness is explicitly nonzero,
so a 4,095-byte copy cannot accidentally match a correct 4,096-byte copy.
No native instructions are patched.

The 19 provider fixtures retain the original caller and replace only the
named provider object. Four FD-plan fixtures return distinct full-width
statuses, including high-word-only and negative values. Nine metadata,
layout or page fixtures return u32 values 1, 0x80000000 and 0xffffffff while
leaving bounded distinctive private effects. One metadata fixture returns
zero with inconsistent output, requiring the original layout provider to
refuse it. Five page-fill fixtures refuse exactly one page in the original
fill sequence, exposing the preserved provider's partial private effects.
The complete page work, summaries, receipts and materialized pages are
compared on these refusal returns.

All 51 source variants pass the unchanged native ordinary admission gate.
Original graph call counts and controlled graph counts remain separate.
Provider path entries inferred from the fixed original caller and oracle
are named admitted paths, not independently instrumented provider entries.

## Failure-state boundaries

Shape refusal preserves every root. A shape-valid prepare first clears its
entire private plan; preflight/provider refusal then leaves outer READY
zero together with the specified full diagnostic and earlier private
effects. It need not restore a prior private READY plan. No live mutable
root exists in this interface.

Validate checks shape and fixed header before freshness. Header and
freshness refusal preserve the existing workspace. After freshness passes,
validate completely recomputes the private plan into the workspace and
compares all 43,752 bytes. A late mismatch may leave a complete READY
workspace while returning EIO; the original plan remains read-only. The
test distinguishes these early and late cases.

The final-byte tests make omitted tail comparisons observable. The full
input freshness comparison covers original request, canonical metadata,
old executable pin and both complete file extents. The NONBLOCK sidecar
lies outside this canonical snapshot and is not qualified by this check.
Future live publication still needs exclusive ownership, generation checks,
the NONBLOCK lifecycle envelope and a separately qualified commit boundary.

## Reproduction and evidence scope

Build and verify the component with released compilers, then run:

~~~sh
python tests/test_disk_init_exec_image_plan.py \
  --native-report build/exec-image-plan/report.json \
  --output build/exec-image-plan-host
~~~

Pure input preparation is available separately:

~~~sh
python tests/test_disk_init_exec_image_plan.py \
  --prepare-only --output build/exec-image-plan-prepared
~~~

Preparation emits PREPARED, with zero compiler, owner and guest entries.
It does not grant semantic or source-control compilation credit.

The complete host path rereads the exact source closure and its snapshots,
compiler binaries and released qualifications, original and controlled
object files, admission inputs and outputs, both caller export addresses,
every loaded text byte, linker/decoder/Python executables and every saved
root record. The component's two transitive ordinary stack calculations
retain the original 65,536-byte reservation and 3x+4096 policy. A future
runtime must analyze its complete callback image separately.

Host success means the stated ordinary terminal-byte contract passed on
the recorded inputs. It does not observe intermediate READY publication,
payload-read ordering before shape refusal, atomicity, a real CR read, a
guest transition or a live A-to-B execution. Runtime/default execve,
argv/envp, physical mapping and architectural return qualification remain
pending.
