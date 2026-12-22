# Directory FD owner cold CI: frozen source and offline controls

This packet adds only `.github/workflows/native-ext2-dir-fd-owner.yml` as production code. It schedules a fresh reproduction of the six original Core, Kernel, Scalar, Views, Subviews and Disjoint compiler profiles, then calls the already published directory FD owner native runner and its saved native replay. It changes no compiler lock, HIA body, ABI, native harness, default dispatcher or prior campaign receipt.

## Actual evidence in this packet

The new workflow passed **8 offline controls**, with **21 recorded child commands**. These controls checked the exact six published bootstrap CLIs and the actual owner native/saved CLI, 13 Bash programs and 5 embedded Python programs, the full 84-input source capture and trigger coverage, real Python success and exit-7 failures, an actual one-second timeout returning 124 with its partial output, source/receipt mutation refusals, and complete archive readback plus a link-escape refusal.

Those executions used Python 3.12.16 and PyYAML 6.0.3. They ran **0 HIA compilers, 0 native owner or gate calls, and 0 guests**. The three small stage-control programs and synthetic Git repositories are explicitly workflow fixtures. They are not compiler qualification or kernel execution.

After the controls, every input was fetched from GitHub and compared as a complete byte buffer: **83 existing inputs at commit `0fe4a972a30c43a417a00b6c3f8c811869ac0550`**, plus the new workflow's immutable Git blob `c143c64b1b2e442e9dac94a7b7752b8591f12b2b`. The source capture contains the owner runner's 81 native inputs and three explicit CI inputs. The final owner documentation, author test and Make wrapper were also fetched and compared separately; together with the six owner files in the closure, all nine final source/harness files match the published owner batch.

The original offline report records that owner publication was pending at test time. It is retained unchanged. `source-commit-readback.json` supplies the later exact commit binding; it does not claim those tests were rerun. An earlier complete 77-file comparison at the previous base commit is retained as preparation history.

## What the future hosted job will execute

The released Core authoring tree is fixed at `f33d8da316de8fdf27b504371f1a5310997ff548`; the Kernel authoring tree is fixed at `565ee9bb13c06e6aaf748611747617379b76c4c2`. All four link-profile producers use the original Kernel compiler directory. The Kernel checked wrapper keeps the observer preflight outside the frozen compiler source closure. There is no candidate-lock or qualification-only bypass.

Each bootstrap stage has a 600-second budget. The unchanged records-controls suite has 300 seconds; when actually executed, that suite includes two real compiler subprocesses and an actual Python timeout. It was not run by these offline controls. The owner native campaign and saved replay each have 900 seconds, the job has 120 minutes, and final archival has 10 minutes. The independent workflow's concurrency policy keeps `cancel-in-progress: false`.

The native invocation is:

```text
python3 -I -S -B tests/test_ext2_dir_fd_owner.py \
  --core-compiler build/ext2-dirfd-ci/compilers/core/native-compiler-rebuilt-2 \
  --views-compiler-dir build/ext2-dirfd-ci/compilers/views \
  --disjoint-compiler-dir build/ext2-dirfd-ci/compilers/disjoint \
  --output build/ext2-dirfd-ci/native
```

Saved replay uses only `--verify-only build/ext2-dirfd-ci/native/report.json --output build/ext2-dirfd-ci/saved`. The existing runner re-executes the native cases and semantic controls; it is not a zero-native inspection. The released R2 cohort has 453 owner calls, 3 semantic-control calls and 4 gate calls per native/replay campaign. That is background for the unmodified runner, not new execution credit from this CI packet.

The owner remains a bounded resident-buffer interface: an immutable image, a 1,336,192-byte context and a 4,096-byte output root. This workflow does not add faultable usercopy, EFAULT behavior, default syscall routing, pathname openat or full Linux acceptance.

## Source, failure and archive records

The workflow copies each source from one buffer, hashes that buffer, and rereads both original and copy. It pins the initial receipt digest through a GitHub step output, then always checks complete source bytes and the three repository HEAD/tree/diff identities. Actual command argv, timeout status, stdout and stderr are retained without changing a failed stage to PASS. The archive step reports archive integrity only and has a raw-output fallback.

Two preparation observations are retained independently. An AI395 file-preparation request returned `launch_unknown`, and subsequent status/read calls reported a missing job directory; no HIA or native command was requested. The completed offline cohort ran in a new primary workspace directory. A preliminary Git readback decoder rejected GitHub's line-wrapped base64. The corrected decoder removes only CR/LF and then uses strict base64 decoding plus complete-byte and Git-blob comparison. This changed no workflow, native source or prior failed record.

`raw-evidence.tar.xz` contains the complete offline programs, 21 command records and original streams, source snapshots, complete Git retrieval buffers, frozen nine-file owner identities, preparation observations and this packet's packing program. Its embedded manifest records every member's type, mode and complete file hash. The packer reads every member back, compares it with the source file, checks all link targets against the member inventory, and rejects unsafe names or special members.

The link-escape negative fixture is intentionally unsafe relative to its simulated workflow output directory. Its target remains inside the evidence packet and is included in the inventory. No archive member is extracted or executed by this verification.

This packet claims no new hosted result. The separate coordinator workflow queued earlier is a different workflow/source cohort and contributes no execution credit here.
## Independent root review

The root reviewer checked all 672 original archive members against their full file bytes, modes, link targets and inventory. It rechecked 84 original source copies, the 21 original child command records and all three actual success/failure/timeout stage streams. Its independent current-source binding covers the 83 existing files using the complete untruncated Git tree and the two subsequently published, fully checked commit inventories through 0fe4a972a30c43a417a00b6c3f8c811869ac0550.

root-review.json, root-current-source-binding.json and root-review.py retain this review. No compiler, native owner, gate or guest was executed by the root review. The original offline report, including its publication-pending observation at test time, remains unchanged. Hosted results remain pending at publication.
