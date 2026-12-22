# Native ext2 directory guest evidence, 2026-12-22

This packet preserves the original failed first campaign and the fresh successful second campaign, complete raw guest streams, all request disks, objects, source snapshots, tool receipts, and the separately executed saved verifier. The five native HIA objects execute the virtio snapshot and image-to-directory-to-dirent64 path. The default runtime remains unchanged and full Linux acceptance remains HOLD.

## Actual execution

| Cohort | Subject compiler calls | Core gate compiler calls | Native gate calls | Guest boots | Coordinator calls |
| --- | ---: | ---: | ---: | ---: | ---: |
| campaign-r1: FAIL before any boot | 10 | 1 | 1 | 0 | 0 |
| campaign-r2: PASS | 10 | 1 | 1 | 8 | 84 |
| saved-r2: PASS | 0 | 0 | 1 | 0 | 0 new; 84 re-observed |

The successful campaign made eight device snapshot calls and 106,500 sector reads. PC and Q35 each ran the three complete real 8-MiB images and the independent 2,098,176-byte maximum-directory structure. Each real-image boot made eleven coordinator calls; each maximum-structure boot made nine. The maximum case checks selected direct/single/double boundaries and tail continuation. It does not claim a complete maximum-directory traversal in this guest.

Every actual guest trace contains the whole context and output for each call, complete loaded image, guards, request plan, all five native text spans, and ABI/stack observations. All eight exit codes were 33. Five actual trace mutations were refused. Saved mode repeated the source/tool/artifact/object/ELF binding, one actual ordinary gate call, and all original byte observations without starting a guest or invoking an HIA owner.

The successful original report is 596,463 bytes, SHA-256 475358938a9dc03451d95a85ae2b3195a4cce9ab6fa396a917667dbfa0fdaed1. The saved report is 344,594 bytes, SHA-256 8436486741d141708da7ad0c6c3268ed01c8f5fd2652b50619e5143c3e715a55. The failed report is 420,634 bytes, SHA-256 f7745c36db201302b3b464a51c2c6bfbec6428309fbf666fc1f386996b4e879a.

## Preserved failures

The initial qualification preparation found a one-byte trailing-newline difference in this private checkout's Disjoint lock copy. Restoring the exact already published lock bytes satisfied the original loader; no release lock was refreshed. The previous bytes and patch receipt remain under preflight-r2-prior.

The first actual campaign passed all HIA compilations and the ordinary gate, then the executable binding refused a writable ELF load segment at address zero. GNU ld had reset the allocation address after a non-allocated metadata section. The old linker script, full FAIL report, raw stderr and generated ELF remain. The corrected script moves metadata after allocated sections and ensures a nonempty data segment. A separate link-only diagnostic passed using old objects, followed by fresh campaign-r2 recompilation. The link-only diagnostic started no HIA compiler or guest. Its output is kept distinct.

## Archive layout and dependency boundary

Every payload member retains its original absolute path below the archive's payload/ prefix. Original receipts have not been rewritten. The packet includes the complete new component directory and the complete reused Core, Views, Kernel and Disjoint tool directories. These are qualified existing tools, not new bootstraps and not resumed work on the cancelled R6 graph.

The QEMU runtime is intentionally not duplicated. The original wrapper and manifest are included, and the successful report binds all 169 runtime files with exact bytes and modes. To rerun the original saved CLI, restore the existing qualified runtime and all original paths. The external runtime archive has SHA-256 117532b8d9429314ed03f716689abad295965fbf2212a0a463e1b906c9df58d3, 17,757,792 bytes, reusable Library ID libfile_fde3_f-d21ee0ea2a5881919013b2e9ef787b5f_8da960a3c0b48191a74898256d846263. The underlying QEMU binary SHA-256 is d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067. The source report also binds the host Python and GNU tools, whose executable bytes are external prerequisites.

The source cohort is the exact payload/HeptaKernel tree and its original source inventory, combining the published mapper/snapshot/emitter with the root's fixed coordinator and the new guest consumer. The report's source hashes are authoritative; the guest tree has no invented Git commit identity.

manifest.json records every regular payload file's bytes, mode and SHA-256. archive-readback.json is produced only after streaming every archive member, checking safe paths and the complete inventory, and comparing it with both the manifest and the still-present original file. Archive PASS is an integrity result and adds zero compilation, native execution, or guest credit.

## Independent root review

[root-review.json](root-review.json) records a complete second read of all 3,215 archive members and 80 bound cohort sources, all 22 original compiler process records, three original gate receipts, all four executable pairs and eight complete guest traces. A second cursor parser follows actual context bytes and checks all 498 emitted real-directory records against the original debugfs listings. Five original trace mutations are rechecked as byte observations. This adds zero compilation, native calls or guest boots. The root review binds the original 169-file QEMU manifest and wrapper; it does not claim to reread the external QEMU, Python or host executable bytes.

[root-review-driver.py](root-review-driver.py) preserves the exact workspace-specific review. It maps archived original paths to already hashed in-memory bytes and checks the 11 relocated contract identities against both complete payloads. It is not a portable replacement for the original saved CLI.
