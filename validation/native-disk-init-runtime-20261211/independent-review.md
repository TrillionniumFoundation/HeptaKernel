# Independent review: standalone disk-init runtime

**PASS for the frozen, fixed-layout, single-BSP runtime.** The current image completes the formal ten-boot campaign with 308 observed CPL3 syscall returns. Actual Multiboot memory admission, the complete native linkage, final resident state, disk-derived executable execution, and current cache publication/reuse all match independent readback. No unresolved implementation or evidence difference was found within that scope.

The default `all` target may select this runtime while preserving an explicit `foundation` target and all full-Linux **HOLD** gates. This review does not change that target or claim a general Linux process environment. The precise findings, per-case hashes, native bindings, host cases and raw evidence paths are in [independent-review.json](independent-review.json).

Review date: 2026-12-11. Reviewer: `/root/elf_exec_review`.

## Evidence identities

| Evidence | SHA-256 |
| --- | --- |
| Native memory host r2, 105 calls | `cdfed329fc15b22fa07954944b4ef6fff018cfe5a094966265be1f2c2ec67e27` |
| Complete memory host trace | `84b338d5c8548ac548ce2b47c0fac36bbe0d6653f7d4c84536bf3016f55d2d41` |
| Runtime build r3 | `30d2b948e02a54bc985216ab302e90736f987509f8cab9ae159bda49fa501d33` |
| Native 42-object build | `a1484abc095fce207545f6356cf14040cca22660b39d059d061e7f655f75bb2b` |
| Formal runtime guest r2, ten boots | `2d998202e2686a17444ee6f579e7da3d3b3c115ae54fdae4735c178a6abd769b` |
| Current cache qualification r2 | `ca2fda5b0db017518bcab0159b8d21d66dad58aab959de110c713d5499445d7e` |
| Executed ELF32, 1,275,396 bytes | `b2362cf6b26a6fd0707fccf363515952752c70e36ffd94204d3e92e5b7f69950` |
| Corresponding ELF64, 1,279,024 bytes | `f7a1756ff4c5f284a662d00c5dadf0da2ac3841b274f53471dab128eea55c76b` |
| Current memory owner source | `3dc587b058685f2ec89b02ea788b62f8acef9f5047df74c716abf3423edfe613` |

The authoritative paths are `/tmp/heptakernel-disk-boot-memory-host-r2/`, `/tmp/heptakernel-disk-init-runtime-build-r3/`, `build/native-disk-init-runtime-r2/`, and `/tmp/heptakernel-disk-init-build-cache-test-r2/`. Only the formal r2 guest campaign receives ten-boot qualification credit.

## Independent method and coverage

This review ran no new VM and invoked no native/provider function. It used separately written standard-library decoders and models; it did not import the project's expected-output helpers.

The host review independently computed all 105 returns and all **1,655,006 actual work bytes**, including shortened-root refusal cases, private scratch, untouched tails, prefix preservation and receipt publication. It also checked **447,102,778 before/after root bytes**, **40,320 guard bytes**, recorded root addresses/non-aliasing, **419 E820 queries**, and **120 reservation queries**. The result is 23 successful publications, 59 ordinary refusals, and 23 refusals of already-published receipt reuse. Host evidence uses actual host virtual allocations; it does not itself prove bootloader provenance.

For every guest, the review decoded actual low memory, the complete high metadata window, kernel RAM, QMP records, CPU registers, page tables, device reservations, and the actual ext2 disk. It computed the complete **16,384-byte native memory work root** from the observed Multiboot input. This includes the private scratch that the original observer retained without comparing bytewise.

Across the ten boots, independent comparisons covered:

- **308 complete 160-byte user-owned return records:** 49,280 bytes.
- **308 whole-page digests**, recomputed from independently modeled user buffers.
- **44,734 file bytes** returned by the exercised read/pread sequence.
- **135,360 final bridge-context bytes**, including 90,240 canonical-state bytes.
- **245,760 final user code/data/stack bytes** and 81,920 copy/neighbor-page bytes.
- **655,760 native ELF-envelope bytes**, including unchanged capacity.
- **163,840 native memory work bytes** and **30,720 page-table entries**.
- **12,169,440 immutable live PT_LOAD bytes**, covering boot/native code and readonly data in all ten guests.
- **Eight complete 4 MiB snapshots** matching their disks, with 65,536 completed sector reads and complete stable DMA contents.
- Ten independently authored 4 MiB backing images, whose retained bytes match the recorded before/after identities.

Intermediate copy pages and kernel contexts are not retained bytewise in this runtime. Per-call digest agreement is explicitly weaker than a full intermediate-page observation. The final pages and canonical context are compared in full.

## Actual handoff admission and ownership

The v2 owner receives three non-aliasing native views:

| View | Actual physical extent |
| --- | --- |
| Low readonly view | `[0, 0x100000)` |
| Extra readonly metadata | `[0x2d6000, 0x3ff000)` |
| Mutable work, 16 KiB | `[0x23d000, 0x241000)` |

The work prefix `[0,32)` contains the actual EAX/EBX and linked kernel bounds; it remains unchanged. Receipt `[32,160)` must initially be zero and publishes `HBMI0002`, version 2. A nonzero receipt returns `-EBUSY` before metadata access and leaves the whole work root unchanged. Other refusals leave the unpublished receipt unchanged but may modify private scratch. Publication assumes exclusive ownership; it is not an SMP-atomic transaction.

The raw info structure and mmap remain in the bounded low conventional-memory window. The owner first canonicalizes the raw map, then admits the **entire extra tail through E820 before reading any high metadata**. Strings and module tables must fit one allowed window; every consumed metadata span is subsequently admitted after outward page rounding. Module payloads are retained reservations and are never parsed. The actual high command line, loader name and module table in QEMU are handled through this separate view.

The trusted precondition remains explicit: the loader and bootstrap must supply readable, stable initial low metadata and exclusive ownership of the loaded image. Neither view lengths nor later E820 processing authenticate the loader or prove arbitrary pre-bootstrap pointers safe. The low 1 MiB view is not asserted to be entirely usable RAM.

All 37 resident roots and the fixed resources are disjoint. Actual runtime ownership is:

| Resource | Reserved physical interval |
| --- | --- |
| Kernel image and resident roots | `[0x100000, 0x2d6000)` |
| Immutable extra loader metadata | `[0x2d6000, 0x3ff000)` |
| DMA plus boundary pages | `[0x3ff000, 0x40a000)` |
| Driver context plus boundary pages | `[0x4ff000, 0x501000)` |
| Snapshot plus boundary pages | `[0x7ff000, 0xc01000)` |

The runtime clears the first-use **CTX256 exactly once after successful admission**. It installs the user-copy alias and starts device I/O only afterward. It does not launch the old foundation allocator exercise. These regions, low/high metadata and modules remain retained for the runtime's lifetime. The failure paths do not clear or recycle a context or buffer after I/O begins. A pending-I/O timeout/reset/recycling scenario was not executed by this campaign.

The two actual memory refusals independently match the native work and complete owned resources:

- **PC, 8 MiB:** snapshot ownership lacks admitted RAM; native status `-ENOMEM` (`-12`), no snapshot/import/user call. The unadmitted snapshot-left page remains an opaque raw observation.
- **Q35, 2 MiB module:** actual module payload `[0x2d7000, 0x4d7000)` overlaps the DMA reservation; native status `-EBUSY` (`-16`). The entire 2,097,152-byte payload remains equal to the independently authored module, and no device initialization occurs.

## Closed native graphs and executable binding

| Composition | Objects | ABI records | Declared rel32 sites |
| --- | ---: | ---: | ---: |
| Disk/VFS/ELF ordinary graph, existing gate32 | 32 | 67 | 40 |
| Boot-memory ordinary graph, existing gate24 | 4 | 7 | 3 |
| Separate privileged terminals | 6 | Separate admitted profiles | No hidden cross-graph ordinary import |

Both ordinary graphs are closed. There are **zero cross-graph externs** and no claimed unified 42-object admission gate. The old 38 objects are byte-identical to the published disk-exec composition; the four boot-memory objects match the separately qualified host objects. Existing mmap/E820/reservation provider bodies are preserved apart from explicit public-symbol adaptation.

The review checked original and second-compile objects, ABI records, gate bundles, every public symbol's common object base, and whole `.text` with only the declared rel32 relocations applied. The total native text is **1,208,929 bytes**. Both ELF formats have matching allocated content and PT_LOAD bytes. All **13 actual assembly native CALL sites** resolve to their declared exports. The complete immutable PT_LOAD is also unchanged in every stopped guest.

The 32/4 composition and six terminals do not establish a new general compiler capability. Internal bridge steps have bound call targets, but this runtime receives no separate measured-call-count credit for each internal step.

The full closure was reread: 180 guest source inputs, 137 runtime-build inputs, 134 native-build inputs, tools, **1,702 guest manifest artifacts**, and **1,517 build manifest artifacts**.

## Disk-derived execution and persistent syscall state

The same kernel ELF32 is used for all ten cases. All programs and disks were created after both runtime-image and observer-input freezing. Independent ext2 decoding recovered the actual `/bin/init`, `/vfs/alpha.bin` and `/vfs/beta.bin` bytes, checked allocation/tree metadata, and matched separate debugfs dumps. The full code bytes, nonce, token and syscall plan are absent from the boot image and present in the disk executable.

The native metadata reply supplies the actual entry. Five unchanged native plans/fills produce the 4 KiB code page and four data pages; the native stack receipt supplies RSP `0x40002f80`. The runtime retains a fixed two-segment placement policy and computes `AT_PHDR` inside the admitted first segment. This is not arbitrary ELF mapping or `execve`.

The independently decoded program instructions combine the random nonce, all 256 initialized data bytes, native auxv entry and initial stack. Actual data/BSS results and complete final pages match:

| Formal case | Entry | Returns | Independently computed execution result |
| --- | --- | ---: | --- |
| PC A, 1 KiB ext2 | `0x40000100` | 66 | `0xea9dd1fbaffd7a99` |
| PC B, 4 KiB ext2 | `0x40000180` | 88 | `0x8b665d93514fe57c` |
| Q35 A, 1 KiB ext2 | `0x40000100` | 66 | `0x19c138fa2cf67a89` |
| Q35 B, 4 KiB ext2 | `0x40000180` | 88 | `0x4bc247f653f9200e` |

The B cases also preserve an actual 1,024-byte loader module in the high metadata window.

A single independent FD/OFD model persists through all 66 or 88 calls; it is not reset at each 22-call program cycle. In A, reads through the original and duplicated descriptor advance the shared cursor by 31 then 37 bytes, reaching 68. In B, they advance by 43 then 29, reaching 72. A following 19-byte positional read leaves that cursor unchanged. Seek/tail/EOF, zero-count, close/reopen, bad-descriptor and unsupported-number results match the actual return records and user-page digests. Final FD0 generations are 12 and 16; final OFD0 generations are 39 and 52, respectively. These values and complete file payloads match the final canonical state.

The last unsupported-number result is full-u64 `-ENOSYS` (`-38`), preserved in the actual raw return frame and user record. The observed last raw frame is the same capture-stack object passed to the native frame adapter. All return registers and selectors are checked; actual stopped CPUs are at CPL3 in each generated program's own pause loop.

There is no kernel call quota, result table, INT80 completion gate or isa-debug-exit device. The external QMP collector observes memory/CPU state and requests stop/quit. It does not write guest memory, and the runtime does not read the program's completion token.

The six formal refusals remain distinct:

- Missing second file, on both boards: importer returns `-ENOENT`; canonical state remains zero and ELF work/user entry are absent.
- Invalid ELF magic, on both boards: import has already completed; native metadata returns its existing code `2`, reply/scratch remain unchanged, and there are no plans, fills, stack publication or user entry. The already imported resident state remains intact.
- Actual low-RAM and module-overlap refusals occur at memory admission as described above.

No whole-boot rollback is inferred from these narrower contracts.

## Page tables, frames and observation limits

All 3,072 table entries per guest match, with only hardware A/D bits masked. Actual CR3 is `0x22e000`. Successful boots expose eight distinct user backing pages: code, stack, four data pages, copy page and neighboring copy page. The two user gaps remain absent. Resource identity mappings and the high syscall-capture alias remain supervisor-only.

The code leaf is RX; stack/data/copy leaves are RW/NX. Supervisor identity aliases still exist, so this is not a global W^X claim. The complete GDT/TSS and all 256 DPL0 IDT gates match; formal fault records remain zero.

The native frame, saved packet and GS descriptor are 16-byte aligned. The initial frame is at `0x2c5120`. The runtime's entry counter records an attempt before calling the native entry helper; it is not sufficient by itself to establish user execution. Formal CPL3 proof comes from actual CPU state and user-owned return records.

Every syscall eagerly stages the entire mapped 4,096-byte copy page. This campaign does not qualify faultable usercopy, short-copy recovery, zero-length no-touch behavior or arbitrary buffers. It also does not provide generic process ownership, a scheduler, dynamic address spaces, per-read ext2 access, writable ext2, Linux process exit or dynamic linking. Diagnostic interrupt/exception behavior applies after IDT setup; early CPU/NXE/mode-switch prerequisites remain separate.

## Development findings retained without qualification credit

1. **V1 actual high-metadata refusal.** Real EBX was `0x9500`, raw map `0x9000/168B`, but command line `0x2d2000` and loader name `0x2d2039` were outside the old low-only contract. Native status was `-95`, before device work. Independent recomputation matched the entire 12,288-byte old work root. The fix introduced a disjoint high readonly capability; it did not rewrite incoming EBX or flags. The older 76-call host qualification remains historical ABI evidence.

2. **V2 initial-frame alignment refusal.** At `0x2c5118`, the populated frame was 8 modulo 16. The unchanged native alignment guard executed the observed `UD2` at `0x20d51b` before CPL3 entry. Memory admission, import, five plans/fills and stack preparation had succeeded; there were zero syscalls. The new runtime aligns the frame and checks frame/saved/GS alignment during build. All 42 native objects remain identical.

3. **First formal-matrix collector failure.** PC B reached 88 returns, but the external collector tried to decode the actual module table at `0x2d6000` from the 1 MiB low dump. Independent readback found the complete table and unchanged payload in the extra dump. The collector now chooses the proper raw view. It also explicitly leaves unadmitted low-RAM snapshot padding opaque. No runtime/native bytes changed. The failed matrix remains failed evidence and contributes no formal boot credit.

The reviewer also identified the first-use CTX256 initialization requirement before VM qualification; the current runtime satisfies it once, after memory admission.

## Cache and default-target assessment

The current cache source is bound to wrapper SHA `5164d8527ee1c16ee715a4442e0d40e7f562a440efde5201d66dc7ed3f22716b`. A changed v1 request produced a new immutable revision:

`revisions/20261211T093747Z-b1f26d693e50/build`

Its selected report is `4bc0e7585d6c690066d6eb5d4b6943813e3b5475427bd4f8c78297160d451c33`. The rebuilt ELF64/ELF32 exactly match the formal runtime. The repeated invocation preserved the revision and complete report/image bytes; the stable links point through `current`. Fresh and reused revisions undergo builder `--verify-only` checks before publication/reuse. The cache keeps failed attempts and uses a locked request plus atomic `current` replacement. The readback verified all 1,517 selected-build artifacts and native/load bindings.

This evidence covers ordinary fresh publication and exact reuse, with zero QEMU boots by the cache test. It does not qualify power-loss durability, failure injection, concurrency stress or automatic installation of the seven required compiler profiles.

No concrete blocker remains to selecting `disk-init-runtime` from `all` for the documented prepared-toolchain and fixed-runtime scope. Preserve `foundation`, make its CI invocation explicit, retain the bounded ABI/ELF/usercopy qualifications above, and keep full-Linux acceptance **HOLD**. At review time `all` still selected `foundation`; the reviewer changed no Make target, implementation source, raw artifact or ref.
