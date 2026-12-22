# Owned getdents64 copyout design and original Linux controls

This checkpoint records the three-phase HIA design and four actual isolated Linux getdents64 observations. It does not qualify an implemented copyout perimeter. The source proposal is in `docs/native-ext2-dir-owned-copyout-design.md`.

The actual host kernel was Linux 6.18.64 on x86_64. The host filesystem is not asserted to be ext2, and this is not an execution of the pinned Linux 7.3.10 source. The original first run made one call and failed because its driver assumed that the first entry was `.`; it was `..`. The second run retained three calls and passed. Both complete command records and their original stdout and stderr are in `raw-evidence.tar.xz`.

With a 24-byte directory record, a writable 22-byte prefix can return 24 when only alignment padding lies in a PROT_NONE page. With the NUL byte inaccessible at prefix 21, Linux returns EFAULT after metadata stores, while both name bytes retain their initial value. The implementation must preserve record field ordering and avoid requiring writable alignment padding.

`source-manifest.json` identifies all 22 original inputs. `root-current-source-binding.json` binds their Git blobs to main at eda808f21d2e3be043b4dac146cc4eb90313e7af. The root independently re-read all 38 archive members, their 37 original payload files, modes, complete copied inputs, and original process streams. `root-review.json` records that review; `root-review-evidence.tar.xz` retains its source and all three preliminary review-schema failures, followed by the final passing review. Those preliminary failures concerned terminal-summary rows and derived metadata fields, not additional kernel executions. The root review executed zero Linux subject calls, HIA compilations, HIA calls, or guests.

The separate root 55-call campaign is not combined into this historical packet and requires its own publication. Subsequent implementation changes, including any choice to compile the begin phase as ordinary Disjoint HIA, require their own source and ABI revision; this original design is retained unchanged.

Pending: HIA implementation, actual mixed-profile compilation, original usercopy-terminal execution, partial-fault byte equivalence, physical workspace integration, final machine-code stack proof, and default runtime adoption. The whole-kernel completion claim remains false.
