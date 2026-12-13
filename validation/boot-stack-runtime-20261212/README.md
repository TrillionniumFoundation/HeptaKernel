# Mandatory boot-stack proof and 64 KiB runtime reservation

This checkpoint integrates the synchronous boot-stack checker into the default
runtime build and cache verifier. The 65,536-byte reservation is admitted only
after recomputing the complete proof from the two actual executable images.
The source-input checks require the checker, its policy and its supporting
runtime sources. A candidate-only proof cannot qualify a cached image.

The exact image is `e96f63c9056657b2ff3150aaab8b6c8ed8773f4bc53c43b3e88ff54b83b57e82`
(ELF32, 2,258,336 bytes). Its synchronous bound is 20,032 bytes; the configured
margin requires 64,192 bytes. All 77 complete native objects, totaling 2,201,816
bytes, match the preceding image
`0ea0e18e3b963e1cfb1b06210197686560097331dbe3eb9e0f089fccc95de298` byte for byte.
All original HIA sources are unchanged. The boot reservation releases 196,608
BSS bytes below the same DMA boundary; this does not reduce ELF file size or
return pages to the runtime allocator. The image ends at `0x3ca000`, leaving
217,088 bytes before `0x3ff000`. Fault, syscall and IRQ stack extents remain
16 KiB, 256 KiB and 256 KiB.

## Validation

| Campaign | Actual boots | Syscalls | Returns | Additional evidence |
| --- | ---: | ---: | ---: | --- |
| Process termination and fstat | 6 | 150 | 144 | Six expected exits; 54 fstat calls; 4,320 stat bytes compared |
| Continuous timer | 4 | 308 | 308 | 1,878 CPL3 IRQs and 41 resumed idle IRQs |
| Memory admission and PMM | 10 | 616 | 616 | Eight allocator initializations; two 8 MiB refusals; 3,701 CPL3 IRQs and 77 resumed idle IRQs |
| Total, one frozen runtime image | 20 | 1,074 | 1,068 | Ten PC and ten Q35 boots |

The PMM matrix covers 8, 16, 32, 64 and 96 MiB on both machines. Eight admitted
boots claim 48 initial process pages and free none. Four loader modules are
retained. The analyzer separately passes four arithmetic controls and rejects
46 assembled or changed-image cases. Cache qualification first verifies the
unchanged report in the same importing Python process, then rejects a missing
proof, altered bound, candidate-only marker and omitted policy input. Reuse
preserves the selected revision, all image/report bytes and public symlinks.

`receipt.json` binds these totals, report identities and every preserved native
object hash. `reports.tar.xz` contains the exact build, analyzer, cache and guest
reports plus their recorded commands and console output; `package.json` binds
every retained file and the complete archive. The large original per-boot
disks, memory dumps and compiled objects are not duplicated in this compact
package. The reports retain their original artifact-manifest identities.

Reproduce with the pinned compiler profiles from the build guide:

```sh
make disk-init-runtime test-disk-init-boot-stack test-disk-init-runtime-cache \
  test-disk-init-process test-disk-init-timer test-disk-init-pmm-runtime
```

The proof remains conditional on the admitted fixed one-BSP boot inputs,
exclusive roots, no early exception before descriptor activation, and the
separately bound native user handoff. It does not prove arbitrary memory
safety, fault/IRQ/syscall stack capacity, nested entry, SMP, scheduling or
general Linux compatibility. The build report remains `BUILT` with
`runtime_qualified: false`; the listed guest campaigns establish only their
specific fixed-process behavior. Full Linux acceptance remains **HOLD**.
