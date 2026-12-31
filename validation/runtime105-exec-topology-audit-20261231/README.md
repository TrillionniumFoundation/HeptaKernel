# Runtime105 saved topology and joint exec consumer gap

## Checkpoint boundary

This read-only checkpoint, dated 2026-12-31, does not compile HIA, execute a native subject, boot a guest, install a runtime, or qualify the new exec path.

The saved-byte audit is durable AI395 job **1a2cc22547e-13a23-4839**, exit 0. Its retained exact script SHA-256 is **efdc0a3b2723b9bd149c37160ccb7ad1ceaa824624be0b4b7fa98a33e239bdcd**. tool-observations.json contains stdout returned by the tool and a transcription of its terminal status. This is **not** a second retrieval of the remote report or binary windows.

The H tunnel disconnected after the audit. The later source-freeze write and its independent read timed out; binary_read then returned tunnel_client_not_connected. This checkpoint does not contain or claim separately retrieved copies of saved-topology-v1/report.json, input-identities.json, window-identities.json or selected-original-windows. The retained freeze_source_bindings_v1.py is an unexecuted candidate; its AI395 write status was unconfirmed.

Those outputs belong under /home/qq/HeptaKernel-work-532aafcf-20261231/runtime105-exec-topology-static-fac9f1c8/. Recover existing files after reconnection; do not repeat a guest, allocator or publication operation.

The complete original resume archive was already read back and published under validation/runtime105-github-restored-complete-20261231/ (main **33029bd0**). This audit uses GitHub resume **52949703838**, artifact **18326623437**. Independent AI395 execution b571827c, default adoption f0809068 and fresh run **52941398550** retain separate identities. Original failed run **52919358826** stays failed; its build report stays BUILT, runtime_qualified=false and guest count zero. The report SHA-256 is f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47.

## Actual saved-byte findings

The script pins the original build report, complete resume execution report and full-archive index. It reads complete case reports, kernel dumps and CPU snapshots for **24 cases**, matching sizes, SHA-256 and archive modes. It decodes **192 complete table pages / 98,304 64-bit entries**. No observer is rerun.

All **16 positive cases** have:

| Field | Saved value |
| --- | --- |
| Configuration | HKVMC001, version 1 |
| CR0 / CR3 / CR4 / EFER | 0x80010011 / 0x41f000 / 0x20 / 0xd01 |
| PDPT[1] slot | 0x420008 |
| Raw PDPT[1] | **0x423027** |
| PDPT[1], clearing only hardware A | 0x423007 |
| Final user PD[1] | 0x409007 or 0x40a007 |
| Final anonymous live count | 0 |
| Prospective heap state/book locations | Zero bytes |

Inactive anonymous tables can retain historical nonzero leaves while the authoritative ledger is empty. Reclamation must follow authenticated owners, not an inactive-table scan. These addresses belong to the old sealed ELF; a new linked candidate requires its own actual symbol/layout binding.

## Live topology and concrete consumer blockers

Original PML4/PDPT/kernel-PD/copy-PT/user-PD/user-PT addresses are 0x41f000/0x420000/0x421000/0x422000/0x423000/0x424000. System context is 0x401000; official PMM is context+4096, anonymous book +8192, PT A/B +32768/+36864, pool work +40960, original claim +53312.

The original callback boot assembly and disk_init_user_paging source establish **one PDPT shared by PML4[0] and PML4[256]**. The latter entry is supervisor-only. A PDPT[1] replacement changes low [0x40000000,0x80000000) and supervisor [0xffff800040000000,0xffff800080000000) together. The live parent is not the empty bootstrap slot.

Supervisor identity mappings of physical RAM remain in the kernel PD. Removing temporary loader aliases does not eliminate every supervisor writable alias to a physical user frame. The new terminal needs explicit custody of all relevant writers.

Initial PT entries are code at 0, stack at 2, data at 4–7, with guards at 1 and 3. Anonymous memory starts at 0x40200000 through user PD[1], with 64 pages in selected table A/B.

The identical **ac_config** function in disk_init_vm_frame.hepta and disk_init_usercopy_plan.hepta has SHA-256 **91f770c0405e967ae1df59040ac8efd4ffd914f791bb0d1b59732bc9ea86fdb6**. It requires PDPT=PML4+4096, kernel PD=PML4+8192, **user PD=PML4+16384**, and the original 24 KiB slab resident inside the image. The usercopy owner guard invokes this configuration check, validates the original paging header/claim and calls the original ownership provider; initial-page lookup reads the original claim at context+53440.

A new pool-owned PD/PT violates this fixed geometry. Merely updating context+56 fails the guard; retaining it describes the wrong hardware topology. Ordinary and privileged consumers must change together.

The original anonymous ownership provider requires an exact occupied set: **original six frames plus anonymous ledger**, including unique owner bits and per-arena free counts. New private or committed eight-frame ownership must be explicit. It cannot be ignored or forged into the immutable boot claim.

The old105 context is HKVMC001, with no admitted heap owner. HKVMC002 heap drafts are a forward compatibility obligation, not an already qualified feature; their publisher also assumes the initial user PT at PML4+20480.

Selected complete source text is retained separately with source commit and tool/Git identities. The baseline is **fac9f1c804f512cbd730db80079c09aaa6e4ca56**; later joint binder source is **60795ebd2a5759ed5587227b07963043469e18f8**. Source-input membership alone does not prove linkage or execution.

## Reusable implementation boundaries

The joint owner has one authoritative 20 KiB lease: PA slots 128+8i, arena slots 192+8i, before/after PMM images at 12288/16384. Roles are stack, code, four data pages, PD and PT. Reserve/abort replay original allocator transitions. Handoff changes the lease phase; it does not publish hardware.

The 64 KiB binder has six payload pages at 24576..49152, PD at 49152, PT at 53248 and comparison-only snapshots at 57344/61440. PD[0]=frame7|7; PT[0]=frame1|5; PT[2]=frame0|NX|7; PT[4..7]=frame2..5|NX|7; every other word is zero. New PD[1]=0, so a future swap removes old anonymous mappings. The bundle is private; it has not materialized its bytes in the leased physical frames.

| Existing module/function | Useful code | Boundary |
| --- | --- | --- |
| Original PMM + joint reserve/abort/handoff | Exact transition and ownership checks | No old-MM retirement or parent publication |
| Joint binder + shadow tables | Private payload and tables | No physical materialization |
| disk_init_vm_frame.ac_release | Ledger-directed staged frees | Anonymous ledger only |
| disk_init_exec_commit_frame_v1 | Complete private 160-byte frame | Must bind the actual saved frame |
| disk_init_exec_commit_prepare_v1 | Private VFS/descriptor/nonblock changes | Preserves old PMM/config/claim/anonymous state |
| x86_cr3_switch.f0 | Exact-current-root reload | Caller owes mode/global/alias checks |
| disk_init_loader_alias_retire | Exact alias retirement pattern | Old fixed slab and six-frame claim |
| vfs_exec_image.exec_publish | Checked CAS then CR3 ordering | Legacy PDPT[0] fixture and different three-page image |
| Draft disk_init_brk_publish | Staged publication pattern | Fixed old user-PT geometry |

The boot paging-activation wrapper also masks the PIC; it is not a suitable whole exec terminal.

## Publication, rollback and TLB obligations

1. Revalidate actual current context, full official PMM, unique lease, raw old parent, linked resources, real frame and fresh full-width statuses. A copied receipt or stale zero status is not authority.
2. Materialize all eight pages into the actual leased frames while private. Cover guard/zero words, NX/write bits, temporary aliases, permanent supervisor access and all writers.
3. Define handoff versus publication ordering. Existing phase-1 abort refuses a phase-2 terminal-owned lease. A failed parent CAS then needs a separate terminal rollback right and proof of non-publication. Never fake the phase or reclaim with copied bytes. If handoff instead follows CAS, its possible refusal must be resolved before claiming an infallible commit suffix.
4. Compare/exchange exact raw old PDPT[1], after semantic checking with only permitted hardware history normalized. Preserve old frame/logical state on lost CAS. Subsequent context writes are not a multi-object atomic transaction.
5. Invalidate both low and high aliases before recycling old pages. Captured CR4=0x20 disables PCID/PGE/LA57. Intel SDM Vol.3A §5.10.4.1 specifies that MOV to CR3 with PCIDE=0 excludes global translations while invalidating current paging-structure caches. Existing mask 0x21020 does not test PGE; retain an explicit appropriate mode/affected-global-page proof. Single-BSP reload does not establish SMP shootdown. [Intel SDM](https://cdrdv2-public.intel.com/843856/253668-sdm-vol-3a-dec-24.pdf)
6. Authenticate old initial and live anonymous owners, and heap only under an installed heap version. Stage frees against a private copy of the actual post-reservation PMM state through the original allocator before the parent commit. Publish the prepared release only after translation retirement. Old embedded PD/PT/anonymous tables belong to the image, not the pool; new PD/PT belong to the eight-frame current owner.
7. Build a coherent new current-MM state and transfer only admitted private VFS/nonblock changes. The private after-context preserves [0,70112), including old PMM and ownership. Blindly copying it over live state undoes real reservation. Advance mapping identity/epoch to reject stale usercopy plans.

## Syscall return and minimum functional increment

The retained callback still traverses the original usercopy/VM/VFS route; unsupported syscall59 has not been installed as this exec path. Callback completion returns the actual captured-frame pointer. A private helper's zero status is not an exec transfer.

The raw frame is 160 bytes: RAX at 112, RIP 120, CS 128, RFLAGS 136, RSP 144, SS 152. RCX/RIP and R11/RFLAGS copies must agree. Private construction/verification covers all 20 words. Precommit refusal preserves old mapping and return convention; returning old RIP after switching the parent is unsafe. Postcommit fault/failure handling, full stack bounds and interrupt continuity remain obligations.

The next useful increment is a **versioned current-MM and exact-owner consumer extension**, keeping HKVMC001/six-frame admission unchanged:

1. Represent historical boot provenance, active six user frames plus PD/PT, pending private lease and retiring old owners distinctly. Validate an exact disjoint occupied set and exact PMM accounting.
2. Adapt ordinary/privileged anonymous and usercopy consumers together: configuration, current initial-page lookup, actual parents/leaves and mapping identity. Do not relax the v1 fixed-slab guards to arbitrary addresses. Keep draft heap unavailable in the new mode until its complete owner/publisher support exists.
3. Add a private whole-MM retirement plan and exact privileged terminal with a specified rollback boundary; reuse the private binder and frame constructor.
4. Install the syscall59 route only after these contracts and static integration are complete, followed by separately authorized qualification. This checkpoint starts no new native/guest campaign.

The new exec path remains **HOLD**. Old105 execution and external default105 adoption do not qualify the new modules.

## Independent source-byte binding completed after the host disconnect

A separate read-only check now binds all 19 saved source files (544,345 bytes) to their independently fetched immutable Git blobs. The 12 snapshots carrying original host size and SHA-256 fields also match those fields exactly. The complete 579,514-byte snapshot JSON is fixed at Git blob `c3b74821586ad8b1bdfd0a15c51430e6c00793ca`; the new check preserves its original execution-history flags.

`check_source_bindings_v1.py`, `immutable-git-bindings.json`, `source-binding-readback.json` and `source-binding-execution.json` retain the exact inputs, implementation, actual zero-exit tool observation and complete result. The result is 8,774 bytes, SHA-256 `a3decfb692fd6493bf6472d4d15c8835dd580a7a48a583f52f4dbb39ab874376`.

This completed check covers source bytes and Git identities. The original host freeze script remains unexecuted, and this check does not retrieve the missing complete host audit report or binary windows. It executes no source implementation, compiler, generated subject or guest.

```sh
python3 -I -S -B check_source_bindings_v1.py \
  --snapshots selected-source-snapshots.json \
  --bindings immutable-git-bindings.json \
  --output /absolute/fresh-source-binding-readback.json
```
