# Ordinary TLS transaction owner

`src/disk_init_tls_owner.hepta` implements the ordinary state transition between
an authenticated task owner, the existing immutable FS/GS request plan, and a
normal return from `native_x86_tls_set_commit`. The implementation uses the
released disjoint HIA profile. Its two-object graph imports the unchanged
`native_disk_init_arch_prctl_validate` from the complete original planner object.
The original planner, compiler locks and ordinary capacity-24 gate are preserved.

The owner supplies a nonwrapping transaction generation, full request and
snapshot binding, current-return checking, and one completion per pending
generation. Hardware sampling, actual task/CPU authentication, exclusion during
the hardware operation and the caller's stack remain integration obligations.
The component performs no privileged instruction and no syscall. It accepts
ordinary allocated buffers; a caller-provided identity is not evidence that the
caller owns the actual task.

## Public ABI

All roots are exactly sized, fully allocated, pairwise disjoint and resident.
Each export uses three pointer/length pairs, returns a full `u64`, and preserves
the two read-only inputs. Multiword state is published with ordinary byte stores
under exclusive ownership; no asynchronous observer or concurrent invocation is
admitted by this contract.

| Export suffix (`native_disk_init_tls_`) | First root | Second root | Third root |
| --- | --- | --- | --- |
| `initialize` | binding read64 | authoritative snapshot read32 | owner mut320 |
| `begin` | binding read64 | material read208 | owner mut320 |
| `validate` | binding read64 | material read208 | owner read320 |
| `complete` | evidence read200 | material read208 | owner mut320 |
| `accept_user_snapshot` | current binding read64 | fresh authoritative snapshot read32 | owner mut320 |

Every word below is little-endian and eight bytes wide.

The eight binding words are version 1, task identity, nonzero incarnation, CPU
identity, nonzero ownership epoch, expected transaction generation, active
kernel-GS base, and reserved zero. Task identity must also be nonzero. CPU and
kernel-GS values are compared at full width and never dereferenced. Their
relationship to the actual executing CPU and task must be established by the
integration caller.

The 208-byte material contains the original raw request at `[0,16)`, the complete
four-word authoritative FS/GS snapshot at `[16,48)`, and the original 160-byte
canonical plan at `[48,208)`. The imported original validator checks all three
subviews. The material retains the complete raw option word even though Linux
dispatch uses its low 32 bits. All SET bases and hardware values retain 64 bits.

| Owner byte offset | Meaning |
| --- | --- |
| 0 | Version 1 |
| 8 | Phase: IDLE 0, PENDING 1, COMPLETE 2, FAILED 3 |
| 16–40 | Task identity, incarnation, CPU, ownership epoch |
| 48 | Nonwrapping transaction generation |
| 56 | Bound active kernel-GS base |
| 64–88 | Cached FS base, inactive user-GS base, FS selector, GS selector |
| 96–303 | Frozen complete 208-byte material |
| 304 | Full status for the current generation |
| 312 | Reserved zero |

The completion evidence is the current 64-byte binding, the complete original
128-byte SET receipt at `[64,192)`, and the actual full-width provider return
value at offset 192. The integration caller must transport that return directly
from the current invocation. Merely constructing matching evidence in ordinary
memory cannot authenticate a hardware operation.

## State transitions

Initialization requires a completely zero 320-byte owner, a generation-zero
binding and an authoritative snapshot with unsigned-16 selectors. It publishes
the identity and initial cached snapshot; repeated initialization returns `-16`
and preserves all bytes. Initialization has to run under the same exclusive
task/CPU authority needed by later transitions. If a nonzero selector is present,
a software thread cache alone is not an authoritative hidden-base snapshot.

`begin` requires an IDLE or COMPLETE owner, exact identity and generation, a
canonical admitted SET_FS or SET_GS plan, and complete equality between its
snapshot and the owner's cached snapshot. The original validator checks every
plan word. GET is outside this owner; a valid GET plan returns `-95`. A SET base
refusal returns its planned `-1` and creates no pending transaction. Options
outside the original planner retain that planner's internal `1` result.

On success, `begin` freezes the entire material, advances the generation by one,
stores `-115` as the pending status, and publishes PENDING last. Generation
`UINT64_MAX` cannot advance and returns `-75` without changing any byte. The
caller must pass the new generation in the binding to validation and completion.

`validate` requires the same PENDING owner and generation, rechecks the original
canonical plan, compares all 208 frozen bytes and checks the complete cached
snapshot. A changed task, incarnation, CPU, ownership epoch, active-GS binding,
generation, request, snapshot or plan cannot authorize that pending transaction.
This is validation of supplied ordinary bytes; physical task binding and
hardware state stability remain external requirements.

`complete` first performs that same validation. A nonzero current provider return
consumes the attempt into FAILED, retains the exact full return as status, and
preserves every cached snapshot word. It does not inspect or trust a surviving
old APPLIED receipt. This rule covers normal precommit refusal as well as a
provider return that may follow a hardware change. The component does not claim
that FAILED preserved hardware or restored it.

A zero current provider return must additionally match every one of the 16
receipt words: version, APPLIED phase, normalized option, fixed target MSR,
desired base, all four before-snapshot words, before active kernel GS, all four
planned after-snapshot words, after active kernel GS, and zero receipt status.
On any mismatch, the owner enters FAILED with `-5`; its old cache is not promoted.
On complete agreement, the owner copies exactly the four planned state words to
its cache, stores zero status and publishes COMPLETE last. Unselected FS/GS
state and the active kernel-GS observation are therefore checked explicitly.

Both COMPLETE and FAILED consume the pending generation. A second completion or
validation returns `-116` and preserves the owner. A fresh SET can start only
from COMPLETE with the current generation and the updated authoritative
snapshot. FAILED blocks subsequent `begin` with `-5` and requires a separately
proved recovery procedure; the component deliberately supplies no reset API.
The immutable canonical plan's original pending words are never cleared or
repurposed. Lifecycle state lives entirely in the owner header and status.

`accept_user_snapshot` handles a legitimate user change to an FS or GS selector
between transactions. Clearing CR4.FSGSBASE alone does not exclude such selector
loads. The enclosing runtime must authenticate the current task, incarnation,
CPU, ownership epoch and actual active kernel-GS base, and obtain a fresh complete
hardware snapshot after capturing that task. Supplying matching ordinary bytes
does not provide this authority. The original snapshot provider reports FS base,
inactive user-GS base and both selectors; it does not itself authenticate the
active kernel-GS base.

The transition first checks all three full-width descriptor lengths. It then
uses the unchanged identity checker, rejects PENDING with `-16` and FAILED with
`-5`, and admits only IDLE with generation zero or COMPLETE with a positive
generation, both with last status zero. The two fresh selector words must fit
unsigned 16 bits. Any refusal preserves all 320 owner bytes and both read-only
roots. Success replaces exactly the four cached snapshot words at `[64,96)` and
returns zero. It preserves the phase, identity, generation, active kernel GS,
frozen 208-byte material, last status and reserved word. COMPLETE at
`UINT64_MAX` can accept the observation, but its next `begin` still returns
`-75`; this transition neither wraps nor resets the generation.

An enclosing callback must not clear an owner to recover from a refusal or
permit a PENDING/FAILED owner to escape through another syscall. Acceptance is
an ordinary observation update under exclusive authority; it does not attest
that a selector was legal at CPL3, execute a hardware instruction, reconcile a
failed SET, or create an authenticated task identity.

Shape/format refusals return `-22`. Wrong identity or stale lifecycle material
returns `-116`. An already pending owner refuses another begin with `-16`.
These are component dispositions; they do not on their own authorize a Linux
syscall return. A refused completion after a hardware call must stop return
until the enclosing owner establishes a consistent task/hardware state.

## Native verification

The author retains the original byte readers and writers with only private
function names changed. It emits HIA source, and the locked native compiler
emits all target instructions. The builder compiles both the new owner and the
unchanged complete planner twice with an empty PATH, uses the unchanged native
ordinary prelink gate, and binds the complete two text sections and ABI sections
to the linked library. The sole allowed native text change during linking is
the declared rel32 call to the original validator.

The canonical stack analyzer checks all five owner exports and both preserved
planner exports. Each uses the unchanged standalone rule
`3 × (measured export bytes + 8) + 4096 <= 65536`. This does not establish the
transitive runtime syscall stack or asynchronous entry safety.

The host test has a separate integer/byte model and compares every allocated
input, every owner byte, and guards after each normal native call. It covers
ordinary initialization, SET boundaries, full-width option and return values,
stale task/CPU/incarnation/epoch/generation, immutable-plan differences, every
receipt field, reused allocations, failed-current-return with old APPLIED bytes,
repeat completion, sequential SETs and generation exhaustion. Incorrect-length
cases retain complete accessible backing storage. No invalid pointer, protected
page, modified instruction stream or deliberate hardware fault is executed.

The original lifecycle test remains unchanged and runs against the extended
owner. A separate accept-user-snapshot campaign checks exact cache-only writes,
all owner phases, complete identity and generation, full-width selector errors,
guarded wrong shapes, and same-allocation refresh/SET/completion sequences. Its
independent byte oracle is also required to reject separately compiled dishonest
HIA variants. The author checks the SHA-256 of each of the original 16 function
bodies before appending the two new functions. The owner object is recompiled;
only the separate original planner object is preserved in full. The graph has
two objects, eight ordinary ABI records and one external relocation.

Build and run with the existing qualified producers:

```sh
python3 -B tests/disk_init_tls_owner_build_support.py \
  --core-compiler /absolute/path/to/native-compiler \
  --disjoint-compiler-dir /absolute/path/to/qualified-disjoint-compiler \
  --output build/tls-owner-component
python3 -B tests/test_disk_init_tls_owner.py \
  --native-report build/tls-owner-component/report.json \
  --output build/tls-owner-host
python3 -B tests/test_disk_init_tls_accept_user_snapshot.py \
  --native-report build/tls-owner-component/report.json \
  --output build/tls-accept-user-snapshot-host
```

Only an actual completed report establishes the observed native call count and
byte comparisons. Runtime and full Linux acceptance remain HOLD until their
separate integration requirements are met.
