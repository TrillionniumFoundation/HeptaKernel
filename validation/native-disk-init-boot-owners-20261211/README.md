# Native descriptor and ELF page owners in the default boot

This capsule preserves the complete final campaign that moves two more default
runtime responsibilities into HIA: publication of the fixed descriptor tables
and coordination of the init program's five code/data pages. Full Linux
acceptance remains **HOLD**. This checkpoint retains a fixed single process,
one BSP, resident roots and an exclusive boot publication boundary.

The selected image contains 44 native objects. The ordinary graph stays within
the unchanged 32-object gate, with 70 ABI records and 46 external relocations.
The separate seven-object boot graph has ten ABI records and three external
relocations inside the unchanged 24-object gate. No combined 44-object gate is
claimed. The architecture caller has one descriptor-owner call and one page
coordinator call; descriptor construction and plan/fill loops are HIA policy.
Early CPU transitions and later descriptor activation (`LIDT` / `LTR`) remain
explicit architecture code.

## Frozen executable and sources

| Item | Identity |
| --- | --- |
| Selected runtime revision | `20261212T035007Z-930e480e222f` |
| Multiboot image SHA-256 | `7a2275a81d89aa3634ec1eb3384f4a87f86067b84242f9243fcc4625fb166ecd` |
| Descriptor source SHA-256 | `573e7ff3c2687cc898987eae62926e4b65546317b48667445bcfa89a1ca9108e` |
| ELF page coordinator source SHA-256 | `1dedd05b6d9c6d1cf7521f8f307ff9453361073baad97902c7dcbae1eeec6ea0` |

The detailed contracts are
[native descriptor publication](../../docs/native-disk-init-descriptor-tables.md)
and [five-page ELF coordination](../../docs/native-disk-init-elf-pages.md).

## Original executed campaign

| Cohort | Result |
| --- | --- |
| Descriptor owner in actual boot graph | 5,409 native calls: 65 accepted, 5,344 refused; 34,531,056 complete root bytes compared |
| Additional descriptor controls | Nine guard/protected-root calls and three separately compiled incorrect publishers detected |
| ELF page coordinator in actual ordinary graph | 831 calls: 199 accepted, 632 refused; 22,867,210 complete root bytes compared |
| ELF supplementary coverage | Four protected-root calls, eighteen retained public-plan export calls; five fill-refusal controls are included in the 831 main cases |
| Existing paging owner in actual new boot graph | 3,422 calls: 96 accepted, 3,326 refused; 84,427,584 complete root bytes compared |
| Default runtime on PC/Q35, writable device | Twelve boots, 308 actual syscalls and 308 returns |
| Same runtime on PC/Q35, read-only device | Twelve boots, 308 actual syscalls and 308 returns |
| Bounded process campaign on PC/Q35 | Six boots, 150 actual syscalls and 144 returns, including 54 `fstat` requests |
| Unchanged-build cache | Same selected revision, exact unchanged reports/images, no new build revision or emulator boot |

The guest cohorts total **30 boots, 766 syscalls and 760 returns**. The six
terminating process syscalls do not return to user mode. Each twelve-boot
runtime cohort includes four successful programs and eight file, ELF or
actual memory refusals; a refusal observed at its intended boundary is a
successful test case, not a booted user process.

The descriptor owner executes once in all thirty boots. The ELF page
coordinator executes in fourteen admitted programs; the other sixteen boots
stop before that boundary and retain zero coordinator work/call state.
The evidence preserves each case separately.

## Complete evidence with concise sidecars

The archive contains all **8,638** original and supplemental artifacts:
the selected native build, all three host campaigns, all thirty guest runs,
the unchanged-build cache campaign, complete frozen source inputs, logs, seven
compiler executables and their qualification reports. The ELF host campaign
already stores repeated before/after roots by content digest: 1,395 distinct
roots containing 9,554,255 uncompressed bytes. No raw host or guest evidence
is dropped to obtain that reuse.

The eight large original reports remain inside their evidence trees in the
archive. `reports.json` provides their relative archive paths, exact sizes,
SHA-256 values and original statuses without adding duplicate report sidecars.
`artifact-index.json` records every artifact path, mode, byte count, SHA-256
and original location. `runtime-selection.json` records the selected revision
and maps original evidence directories to archive prefixes. `commands.json`
points to recorded command artifacts and logs; missing shell invocations or
inherited environment values are not invented.

`source-binding.json` records all **208** distinct reported source identities.
Every source matched the current checkout at freeze time and every corresponding
original report input snapshot. The captured source bytes are included under
`source-at-freeze/`. Later worktree changes are excluded from this campaign.
The retained tool identities include the emulator and host tools; the complete
host environment and emulator binary are not bundled. Compiler binaries and
qualification reports are bundled.

Prior development runs and later campaigns are excluded from the selected
cohort and contribute no result counts. Original reports retain their absolute
paths for provenance; use the archive-prefix map when locating their contents
within the capsule.

## Independent archival reconstruction

`independent_readback.py` imports neither kernel code nor the original test
implementation. During retention it checks all 5,409 descriptor trace records,
reconstructs every successful IDT/TSS/GDT publication from the original request,
and checks every ordinary refusal preserves every root. All 831 ELF trace
records and all content-addressed roots are reread and decompressed; their
references, report hashes, unchanged ELF payloads and prepublication refusal
boundaries are checked again.

It also decodes the actual retained kernel-memory dumps from all thirty boots.
For each dump it independently reconstructs the full 2,112-byte descriptor
request from linked allocations and all 256 trap labels, all 4,272 table bytes,
and the sixteen-byte call/status record. The GDT TSS busy type is checked
exactly; only the applicable hardware Accessed bits are masked.

For ELF coordination it reconstructs the complete 488-byte work record directly
from the retained program's ELF headers, including all selectors, five plans,
statuses, receipts and six-word summary. It checks the sixteen-byte call/status
record and verifies zero state for every case that stops before loading.
This compares 192,000 descriptor-related bytes and 15,120 ELF coordination
bytes across the original thirty boots. Results are in
`independent-readback.json`.

These archival checks add **zero** native calls or emulator boots. The original
host and guest campaign counts are not increased by packaging or verification.

## Verification

Run from the repository root:

```sh
python3 -B validation/native-disk-init-boot-owners-20261211/verify_evidence.py
```

The verifier requires only the committed capsule files. It verifies each
sidecar, every archive part's offset, size, SHA-256 and Git blob SHA-1, the
combined archive digest, the XZ checksum, and every member's canonical relative
path, uniqueness, size, mode and SHA-256. It streams the archive without
extracting or executing its members. All parts are at most 2 MiB.
`package.json` and `readback.json` record the completed checks.

`retain_evidence.py` documents the packaging procedure and consumes the original
frozen source snapshots and evidence paths. Repeating archive verification does
not need the hidden local staging directory, the original checkout or a running
emulator. Rebuilding and executing the runtime requires the pinned tools and
prerequisites in [the build guide](../../docs/build.md).

## Scope limits

Descriptor stores remain bytewise and require exclusive ownership without
another observer of partially published fields. One BSP and disabled ordinary
interrupts alone do not establish that exclusion. Numerical target checks do
not prove executable or physical provenance; the final-image bindings and
caller ownership requirements remain separate obligations. The host suite does
not execute privileged activation instructions.

ELF planning completes before page writes, but provider failures during filling
can leave earlier pages published. The operation has no atomic whole-load
rollback, and the caller must stop before exposing partial pages. General
executable layouts, live process replacement, dynamic linking, fault recovery,
interrupt management, SMP, scheduling and full Linux compatibility remain open.
