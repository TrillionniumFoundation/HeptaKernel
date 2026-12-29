# Exec frontier: native observations and saved replay

This package preserves three original native campaigns, replays their saved main-call records, and binds their actual production objects to the selected runtime102 images. Original tests, HIA sources, compiler qualification gates and the production entry are unchanged.

| Campaign | Saved main calls | Production provider graph | Separate controls |
|---|---:|---:|---:|
| Exec fetch | 319 | 22 real HIA ext2-parser cases | 297 C parser-double cases |
| Exec preparation | 208 | 118 real-provider cases | 90 C provider-control cases |
| ELF pages | 831 | 826 production-graph caller cases | 5 altered HIA fill-provider cases |

All 1,358 main records are replayed in original order. The reader reconstructs original inputs and compares complete saved output roots, statuses, labels and provider classification. Fetch also checks per-import traces, all 22 real ext2 input snapshots, deterministic payloads, independent debugfs dumps/stat output and recorded e2fsprogs commands/streams. Preparation checks every root and saved instrumented import order. Pages checks all root blobs, immutable payloads, partial publication and recorded allocation geometry.

The semantics are **same-original-oracle**: this reader reuses frozen original Python oracles. It is not a second independent semantic implementation.

## Original evidence limits

Fetch did not save post-call disk bytes. Its native readonly-disk assertion remains original-run evidence; saved replay compares stored workspace/image outputs and import traces. Preparation and page guard byte values were not saved and are not replayed.

The page campaign also completed four protected child calls and 18 retained-provider public calls. Saved child labels/exit statuses and original terminal counts are checked. Their full output roots were not retained, so those 22 calls receive no semantic replay credit.

Root-provided PTY requests, launch observations and complete exit observations are preserved. The reader checks byte counts, raw/text digests, process/session identities, exact original arguments and final JSON results. PTY output combines stdout and stderr; no separate-empty-stderr claim is made.

## Runtime102 binding

The original 101 native objects remain intact; runtime102 adds the anonymous-header configuration object. The recorded production entry adopted this build. The reader checks the actual 102 sealed object hashes, resolves every native rel32 target, and compares every byte of all 102 native text sections and all HIA metadata in both ELF64 and ELF32 images.

Real fetch, prepare and page shared graphs are separately bound to their objects, then mapped by complete object-byte identity into runtime102. The five altered fill-provider graphs remain separate and receive no production-provider credit.

This is native-unit evidence plus static image consumption. It does not close syscall 59, establish a process exec transaction, or claim a default guest execution by this package. Runtime qualification and full Linux acceptance remain HOLD.

## Saved replay

Use fresh output names; each new result retains its exact reader source beside it:

~~~sh
python3 -I -S -B tests/replay_disk_init_exec_frontier_v1.py --campaign-root /absolute/exec-native-r1 --runtime-report /absolute/runtime102-r1/report.json --production-report /absolute/production102-r1/report.json --output /absolute/new-replay.json
python3 -I -S -B tests/replay_disk_init_exec_frontier_v1.py --verify-report /absolute/new-replay.json
~~~

The reader blocks ctypes payload loading, subprocess APIs, exec/spawn/fork APIs and mmap. Positive replay and 20 altered-evidence controls perform no native subject execution, compilation, relinking, guest run or child-process launch.

## Complete retained files

raw-evidence.tar.xz is content addressed. manifest.json maps each logical path to its exact byte count, SHA-256 and original mode. Each distinct payload appears once at blobs/<sha256>. Every member is read back, every logical reference is checked, and all required in-task replay inputs must be present.

The capture includes original campaign trees and PTY records, baseline101, runtime102, the production entry, configuration component, restored 13-profile compiler tree, verified in-task source/report/artifact files, and all replay attempts with their exact reader snapshots. Existing files are not shortened or rewritten. Unstored guard or post-disk observations are not manufactured. Concurrent descendant guest campaigns under the production-entry directory belong to separate tasks and are excluded; every verified production-entry dependency remains captured.

External system-tool identities are recorded rather than embedded. Strict semantic replay needs the original recorded base and exact external tools; receipts must not be rewritten to substitute a different environment. Archive-byte inspection needs no restored compiler or native executable:

~~~sh
python3 -I -S -B tools/retain_disk_init_exec_frontier_v1.py --verify-archive validation/native-disk-init-exec-frontier-v1-20261228/raw-evidence.tar.xz --summary validation/native-disk-init-exec-frontier-v1-20261228/summary.json
~~~

Create a new capture from a completed replay:

~~~sh
python3 -I -S -B tools/retain_disk_init_exec_frontier_v1.py --replay-report /absolute/completed-replay.json --output /absolute/repo/validation/new-validation-directory
~~~
