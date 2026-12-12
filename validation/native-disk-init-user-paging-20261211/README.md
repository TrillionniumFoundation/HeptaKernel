# Native publication of the default init address space

This capsule retains the complete final campaign for
`src/disk_init_user_paging.hepta`. It qualifies a bounded, exclusive boot
publication into the default disk-init image. Full Linux acceptance remains
**HOLD**. It does not qualify general virtual memory, live atomic PTE updates,
SMP shootdown, allocation/reclaim or faultable usercopy.

The native owner validates all 3,072 bootstrap table entries before publishing
twelve entries and a 32-byte receipt. Its caller binds the numerical physical
addresses to the linked roots and reloads CR3 before using the affected
aliases. The bytewise publication requires all actors to exclude those aliases
through the successful reload; one BSP and IF=0 alone do not establish this
precondition. See [the complete contract](../../docs/native-disk-init-user-paging.md).

## Executed campaign

| Cohort | Retained result |
| --- | --- |
| Paging owner from the actual six-object boot graph | 3,422 native calls: 96 accepted and 3,326 refused; 84,427,584 complete root bytes compared |
| Independent guest-observer controls | 2 legal hardware-bit states accepted; 113 altered states rejected |
| Default-runtime PC/Q35 regression | 12 boots, 308 actual syscalls and 308 returns; four successful programs and eight file/ELF/memory refusals |
| Bounded process PC/Q35 regression | 6 boots, 150 actual syscalls and 144 returns, including 54 `fstat` requests |
| Paging observations across the two guest cohorts | 16 one-call publications and 2 actual memory refusals; all 55,296 table entries, exact active CR3 and complete request/receipt bytes observed |
| Resident frame host regression | 497 calls across ordinary, identity, metadata, process and refusal cases |
| Unchanged-build cache | Stable report/image links and exact artifact reuse; no additional emulator boots |

The runtime contains 43 native objects and fourteen external assembly call
sites. Its separate closed graphs contain 32 and six objects. The boot graph
has nine ABI records and three external relocations, admitted by the unchanged
24-object gate. No combined 43-object prelink gate is claimed.

The original selected revision is
`20261212T032205Z-61741a4613df`. Its Multiboot image has SHA-256
`cf88e45884e3f67c332cdc5f9881e4e72dcd934ce1e759a9aa807740fd5f536f`.
The paging source has SHA-256
`df7fd7a2dc0bae94ff4268c6984551ab29e5cebb8a76ef96951c2a3ba8615f91`.
These describe this frozen checkpoint, not arbitrary subsequent changes.

## Evidence and independent reconstruction

`summary.json` describes the exact cohort and limitations. The six original
reports are copied without rewriting their absolute paths. `runtime-selection.json`
maps those original paths to archive prefixes. `source-binding.json` records
201 source identities reported by the campaigns, 208 frozen inputs including
supplements, and the execution tools and seven locked compilers. Every reported
source matches the corresponding preserved input snapshot and original
read-only checkout.

The ordered `evidence.tar.xz.part-*` files together contain one complete tar.xz
archive. `artifact-index.json` records every original artifact, its byte count,
mode and SHA-256. The payload retains all six selected evidence trees: the
built image and object graphs, every host trace, every guest disk/program/raw
memory observation, commands and logs, complete frozen sources, compiler
executables and their qualification reports. Prior development runs and later
fresh reruns are excluded from this cohort and contribute zero result counts.
The full host environment and emulator binary are identified but not archived.

`independent_readback.py` imports neither kernel code nor the original test
implementation. During retention it rereads every host trace record, reconstructs
all successful publications from request words and the twelve documented
indices, and checks every refusal preserves all roots. It also reconstructs
all eighteen guest table roots directly from the raw kernel-memory dumps,
allowing only the documented hardware A/D bits, and verifies request, receipt,
call/status diagnostics and active CR3 against the original observations.
The results are in `independent-readback.json`. Archival replay adds **zero**
native calls or emulator boots to the original campaign.

The source freeze supplied the correct paging report hashes. An unfinished
retention script had still referenced the earlier `fstat` campaign. This
capsule corrects that packaging defect; the selected paging reports and raw
artifacts are preserved exactly. It does not relabel `fstat` evidence as paging
qualification.

## Verify the capsule

Run from any directory, using only the committed capsule files:

```sh
python3 -B validation/native-disk-init-user-paging-20261211/verify_evidence.py
```

The verifier checks every sidecar digest, every archive-part offset, size,
SHA-256 and Git blob SHA-1, the complete combined archive identity, the XZ
checksum, and every member's relative path, uniqueness, size, mode and SHA-256.
It reads the archive as a stream without extracting or executing members.
`package.json` and `readback.json` retain the completed verification result.

`retain_evidence.py` is the documented packaging procedure for the original
frozen inputs and original absolute paths. Repeating archive verification does
not require those paths, compilers, QEMU, disks or the hidden local staging
copy. Rebuilding and rerunning kernel behavior requires the pinned toolchains
and documented prerequisites in [the build guide](../../docs/build.md).
