# Native loader-alias retirement coordinator: fresh standalone recovery

## Qualified scope

The new four-word HIA coordinator owns the loader-alias retirement call count,
provider invocation, complete result publication and return ordering. It was
rebuilt and executed from base
`50b81576363f7655f9b11a312aa2745206b1347b` on 2026-12-20 in an independent
checkout. This qualification belongs to the exact new source and evidence
below. The earlier environment and its unpushed loader-alias archive were lost;
no earlier execution count, result, or qualification is reused.

The production source is `src/disk_init_loader_alias_retire_start.hepta`.
Its export is `native_disk_init_loader_alias_retire_start`; its existing profile
is `hepta.hia.program.kernel-tlb.v1`. The default bootstrap and runtime builder
are unchanged. The component is **standalone qualified**, and
`default_runtime_qualified` is **false**. Full Linux acceptance remains **HOLD**.

| Fresh evidence | Result | Exact boundary |
| --- | --- | --- |
| Production native build | 1 native object; two identical empty-PATH compiles per source | Coordinator and predecessor compiled separately |
| Retained predecessor body | 17 HIA functions, 23,923 machine bytes preserved | Exact private renaming; all internal machine bodies retained |
| Stack | 9,032 reachable machine-stack bytes; 31,216-byte required reservation | Original `3 * (stack + 8) + 4096` rule; 65,536-byte capacity |
| Ordinary-provider host suite | 134 native subject entries; 6 compiled controls detected | No production privileged text loaded or entered on the host |
| PC/Q35 guests | 18 completed boots across 9 cases | Exact production native text, four scalar arguments and 73-byte call transport bound in both ELF64 and ELF32 images |
| Guest outcomes | 14 admitted provider paths; 4 successful retirements; 4 state-admission refusals | Five admitted provider-refusal cases per machine |
| Saved verification | Native, host and guest records re-read | No new native subject entries or guest boots are credited |

The full recovery evidence is in
[the recovery validation directory](../validation/native-disk-init-loader-alias-retire-start-recovery-20261220/).
The manifest identifies every member of the complete archive; the summary
separates the successful campaign from the retained failed host attempt and
compile-only fixture diagnostics.

## Original ordering and new ABI

The pinned original `arch/x86_64/disk_init_boot.S` increments
`loader_alias_retire_state`, supplies request/table/receipt pointers to
`native_disk_init_loader_alias_retire`, stores all 64 result bits at state+8,
then applies a full-width zero-success continuation guard. The new HIA
coordinator represents the count/invocation/publication sequence. A future
runtime caller must still bind its full-u64 success-only continuation guard.

The four scalar words are:

| Parameter | Borrowed extent | Alignment | Role |
| --- | ---: | ---: | --- |
| `request:u64` | 320 bytes | 8 | Existing immutable paging/ownership request |
| `tables:u64` | 24,576 bytes | 4,096 | Existing six-page page-table slab |
| `receipt:u64` | 64 bytes | 8 | Existing retirement receipt |
| `state:u64` | 16 bytes | 8 | Wrapped call count at +0; full provider result at +8 |

The ABI is declared in
`compatibility/disk-init-loader-alias-retire-start-abi.json`. The two state words
use the predecessor's paired 32-bit loads and stores. No atomic multiword
publication is claimed.

Before any memory access, the coordinator admits the entire state extent in
`[0x100000, 0x5df000)` and requires its disjointness from each declared provider
root. Ordered subtraction checks distance without constructing wrapping end
addresses. An invalid state returns 6 without invoking the provider or
modifying any root.

For an admitted state, the coordinator loads the full count, adds one modulo
2^64 and publishes it before calling the exact retained provider once with the
unchanged three arguments. The previous status stays intact until that call
returns. It then publishes all 64 result bits and returns the same value. A
nonzero provider status is not normalized, narrowed or hidden.

State admission does not replace any predecessor validation. The original
provider retains its IF/mode, root geometry, ownership claim, empty receipt,
CR3, parent-entry and complete table checks, and its five-alias retirement
action and CR3 reload.

## Inputs and ownership prerequisites

Scalar numeric checks cannot prove memory provenance. The caller must supply
owned, resident storage for all four declared extents. The observation root
must additionally be writable and disjoint from executable code and every
active stack. Those facts are explicit ABI preconditions.

The caller is an exclusive BSP context that excludes concurrent, NMI and
reentrant use of the observation words and all retiring aliases. The original
provider prerequisites remain in force: genuine physical frame ownership,
completed ELF fills and an immutable paging request. Code, stacks, observation
storage and provider roots must remain accessible after all five temporary
aliases are removed.

The guest fixture satisfies these bounds using explicit ELF LOAD storage,
six synthetic noncontiguous physical frames, an independent request/table
constructor and a real 65,536-byte stack. This fixture is not evidence that the
default allocator produced the claim or that native ELF fills ran earlier.
There is no post-retirement page-fault probe or global W^X qualification.

## Exact source and body binding

The source author accepts only these pinned predecessors:

| File | SHA-256 |
| --- | --- |
| `src/disk_init_loader_alias_retire.hepta` | `5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec` |
| `arch/x86_64/disk_init_boot.S` | `f6b7ed3d7cfb9de52354be979fbdbe641915420b65049f3eab8c6f4a57de6e99` |
| New coordinator source | `1a6c169a1e9fbfd7df9df7fb0101642e31c869e0f5a898aae6eea779c40b03b8` |

`tools/author_disk_init_loader_alias_retire_start.py` privately renames the
predecessor's f0 to `las_provider` and prefixes its other function names. The
inverse mapping must reconstruct the complete original body exactly. Native
qualification separately compiles that predecessor and checks its entire
internal machine-body block in the coordinator object. The predecessor's
three-argument public SysV adapter is replaced by the new four-argument public
adapter; that difference is explicit, and is not counted as retained code.

The compiler is checked against the repository's existing pinned kernel
toolchain. Each source is compiled twice with an empty PATH, and the complete
objects must agree. The production object has no external imports or
relocations. Its complete reachable call graph is decoded under the original
stack rule. No profile allowlist, mixed-native prelink gate or reservation is
expanded. This one-object standalone component claims zero new ordinary
graphs and does not alter an existing runtime object count.

The recursive local Python source closure, ABI, source author, predecessor,
original bootstrap and fixed compiler lock are snapshotted in the evidence.
Saved verification requires both the current exact sources and those saved
copies to match. Historical or similarly named components receive no
qualification credit from these results.

## Host observations and negative controls

The host suite replaces the privileged provider with an explicitly ordinary
observed or pure provider, while retaining the actual coordinator and paired
load/store helpers. Its objects are compiled natively twice; the linked
library's full text must equal the object text. A PIE C observer maps only
process-owned low-address allocations with `MAP_FIXED_NOREPLACE`, records all
actual bytes before and after each entry, and checks the complete in-memory
subject text before and after execution. Privileged production text is never
loaded in this host harness.

An independent oracle imports no production author, builder or emitted object.
Across 134 outer entries it checks wrapped counters, full-width results,
entry-time count and previous-status observations, unmodified provider
arguments, numeric/range/alignment and overlap refusals, and deterministic
full-u64 pure cases. Each entry compares all 69,632 owned allocation bytes,
including surrounding bytes, before and after the native call.

Six separately compiled controls are required to disagree with that oracle:

1. Move the count publication after the provider call.
2. Clear the previous status before provider entry.
3. Narrow the updated count to 32 bits.
4. Narrow the published provider status to 32 bits.
5. Narrow only the returned status to 32 bits.
6. Exchange request and table arguments.

Controls use full-width witnesses; they are counted as six control entries,
not successful subject cases. All six are detected. Saved verification replays
the raw input/output protocol and all allocation comparisons; it does not
invoke a subject.

The first host attempt of the preceding fec5495 recovery batch completed 102 observed-provider entries, then
failed to compile the pure fixture because checked shifts lacked a declared
`trap` effect. Compile-only diagnostics established that effect requirement.
The final fixture declares `effects(trap)` for those checked shifts. No
production source or profile changed. The failed attempt is retained
separately and is not added to the final 134-entry qualification total.

## Real PC/Q35 observations

Each of the following cases executes on both machine types with the pinned
QEMU binary and wrapper:

| Case | Full returned status | Expected behavior |
| --- | ---: | --- |
| Success | 0 | Increment count, clear five aliases, publish receipt and status |
| Counter wrap from 2^64−1 | 0 | Publish zero count, then retire normally |
| Unaligned request | 6 | Retained provider refuses; state records its full result |
| Nonempty receipt | 17 | Retained provider preserves receipt and tables |
| Actual CR3 points to a distinct PML4 | 9 | Retained provider refuses root mismatch |
| Unexpected table entry | 10 | Retained provider refuses complete-table mismatch |
| IF enabled with both legacy PICs masked | 16 | Retained provider refuses before retirement |
| Unmapped, out-of-range state scalar | 6 | Coordinator refuses before any state access or provider call |
| State overlaps the receipt | 6 | Coordinator refuses with all state and receipt bytes unchanged |

Both ELF containers retain the exact entire production object text, including
the original provider body. The image verifier binds four 64-bit MOVABS
arguments, their unmodified-register observations, and the direct call target
as one 73-byte sequence. It verifies the actual root/stack/frame LOAD extents,
permissions, initial contents and symbol addresses.

The guest captures the four actual argument registers, full return value,
call-boundary CPU state and stack pointer, and all 24,976 root bytes before and
after the call. The independent predecessor model predicts provider behavior.
Only monotone hardware A/D additions at independently declared present
entries are allowed in page-table comparisons; absent entries receive no
allowance, and all five retired entries must be exactly zero. Request,
receipt and state comparisons are exact. The observed stack pointer is the
same declared top before and after the native call.

The 14 admitted provider paths follow the byte-bound coordinator's single
retained call. There is no separate instrumented provider-PC counter. Four
boots observe successful retirement, and four refuse state before provider
entry. The 18 saved serial streams and both ELF images per case are re-read
during saved verification. This remains a component fixture qualification,
not a default boot acceptance run.

## Reproduction

Use a new output prefix; fresh runners reject existing output directories.
From the repository root:

~~~sh
make -f tools/disk_init_loader_alias_retire_start.mk \
  LAR_BUILD=/absolute/new/output \
  LAR_KERNEL_COMPILER_DIR=/absolute/pinned/kernel-compiler \
  LAR_QEMU=/absolute/qualified-qemu/runtime/run-qemu \
  LAR_QEMU_BINARY=/absolute/qualified-qemu/runtime/usr/bin/qemu-system-x86_64
~~~

The supplied wrapper and binary must have the fixed identities checked by the
guest runner. The native and host stages do not execute production privileged
code. The guest stage is the only production execution stage.

To re-read an existing complete campaign, run
`loader-alias-start-replay` with `LAR_NATIVE_DIR`, `LAR_HOST_DIR` and
`LAR_GUEST_DIR` pointing to its saved subdirectories. The checked-in recovery
archive uses `native-r1`, `host-r1` and `guest-r1` in the final r2 output root. Saved checks execute no guest
and add no native subject count. The standalone makefile is not included in
the root build, and this batch changes no default-runtime input.

## Renewal after the checker update

The initial fec5495 recovery qualification remains preserved as historical
evidence. Its source closure included the older boot stack checker, so its
PASS records are not reused for this current-main qualification.

The final batch was freshly compiled and executed in
`build/loader-alias-start-recovery-r2/` from current main
`50b81576363f7655f9b11a312aa2745206b1347b`.
It binds the fba02a1 checker update and its exact repeat-decode regression source:

- `tools/check_disk_init_boot_stack.py`:
  `5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb`.
- `tests/test_disk_init_boot_stack_repeat_decode.py`:
  `8b9e27cf3cd0d97613ac43fb63df71513bd16a64b58243bbce656560cce1db3d`.

The regression source is explicitly included in this component's source
closure. The actual native, host, PC/Q35 and saved campaigns all ran again;
their counts are reported independently, without adding the earlier campaign.
The complete earlier candidate archive, manifest, summary and handoff are
retained under the new evidence's `history/` directory.

The final closure is checked against all 41 implementation paths in the
runtime98 publication manifest. The recorded intersection is empty. The
default runtime98 qualification is separate; this loader-alias component
still has no default-runtime integration or acceptance claim.

## Default boot stack comparison

The numbers use two related reporting conventions. This component's raw
9032-byte Analyzer result excludes its outer CALL return address; the component
rule adds that 8-byte slot before applying the 3x factor and 4096-byte reserve.
The default boot proof already includes that slot in its path bound.

| Path | Same boot-path metric | Required reservation |
| --- | ---: | ---: |
| Original standalone provider at the current boot site | 8160 | 28576 |
| New coordinator projected at that same site | 9040 | 31216 |
| Existing default runtime98 global maximum | 20320 | 65056 |

The original provider entry itself measures 8152 bytes. Its current boot caller
has zero live stack debt, and its recorded call bound is 8160. The new entry
measures 9032 bytes; its same-site call projection is 9040, an 880-byte increase.
The native peak chain is public adapter -> f0 -> las_provider ->
las_retire_request -> las_retire_claim_valid -> las_retire_extent.

The current global maximum instead passes through exec_start, exec_fetch and
disk_exec_parser. If only this zero-debt loader call is replaced, the projected
maximum remains 20320 and the reservation remains 65056, leaving 480 bytes of
reservation margin within the unchanged 65536-byte capacity. This arithmetic
does not establish a new default-runtime proof. A final image must still bind
the new four arguments and observation root, full-width continuation guard,
exact native graph and complete stack analysis, followed by its own runtime
acceptance. No default integration or capacity increase is claimed.

The complete existing runtime98 boot proof and the actual component/provider
analysis are retained in the evidence under stack-reference/. The comparison
record explicitly marks the new-call calculation as a conditional projection.
