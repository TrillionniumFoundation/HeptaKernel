# AI395 cold reproduction of owned getrusage copyout

The locked HIA producers and the owned-page getrusage production graph were
rebuilt in an isolated AI395 checkout of remote commit
`1688ca06efb15993c51b6591ad0649e6f4ce2bdb`. The six resulting objects and the
complete 191,708-byte machine-code text section are byte-identical to the
original retained graph. The remote native saved replay passed, followed by
an independent local readback of every archived payload.

## Source and execution identity

`source-tree-binding.json` records the fetched remote Git commit tree
`56e289d2814cd0292c90b759e74ebd30db95b604`, which equals the tree of local
commit `4eab4775149b09fbe8393ae6875699ea79109665`. All 175 selected source
files and their native-build snapshots match that local tree, the current
frozen files and the original native report. The separate 185-input frame
closure also remained unchanged throughout the independent review.

The Core source remains pinned to
`f33d8da316de8fdf27b504371f1a5310997ff548`, and the kernel producer source to
`565ee9bb13c06e6aaf748611747617379b76c4c2`. Cold bootstrap creates Core,
kernel, views, subviews, disjoint and User-view producers. The subsequent
production build performs the six original source pairs, twelve compiles in
total, and retains all metadata, relocation, complete-text and exported-stack
checks. The native report has SHA256
`26bd431146218d2db60714db4df0633c9a869165dbff363ba3613d0f2ebd7fc3`.

| Durable AI395 job | Completed operation |
| --- | --- |
| `1a2946e63f7-d253-23d` | Six cold producer bootstraps |
| `1a2947dd168-d253-313` | Original six-object owned production build |
| `1a294826b66-d253-348` | Native saved replay and complete object/text comparison |
| `1a2949b27d0-d253-481` | Archive and complete payload readback |

## Complete retained evidence

The archive contains 3,644 payload files with 109,929,788 bytes, plus its
embedded manifest. These comprise 3,216 compiler-custody files, 175 source
files and 253 native-build/replay files. Every member is a unique ordinary
relative file, with its complete size, mode and SHA256 checked independently.
Six original objects and the complete production text are compared as bytes,
in addition to their hashes. The production library was not loaded.

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| `evidence.tar.xz` | 2,665,132 | `0f30a3a0485a593df00016f945a137329231b6d9f5ba89777e93217f2e94af49` |
| `manifest.json` | 1,141,347 | `b6ed6cb25544ea7b841ade8570360ae1cb40eca696b652b553e371e02caa241b` |
| `readback.json` | 22,380 | `5be9165f0333783fda9af78fcae93b1405b8fe16080dca747d8102067a60c471` |
| Complete `.text` | 191,708 | `d9a49f5fafe6a4c074a7331b58ce9b91f461f496a23dc5328c41efd6a7aa04f8` |

`archive-receipt.json` is the exact remote receipt. `readback.json` is the
independent local comparison; `verify_archive.py` retains the exact
workspace-specific program that produced it, including its original input
paths and create-only publication behavior. The native command, stdout,
stderr, terminal report and saved replay are also exposed beside the full
archive. The first local attempt to access an absent remote Git commit is
retained in `local-git-attempt-r1.json`; qualification instead uses the
available local commit and the separately fetched equal remote tree.

The adjacent [owned CI publication](../task-getrusage-owned-ci-v1-20261220/)
adds a second fresh six-producer bootstrap with the exact CI sparse patterns.
Its complete sparse output reuses identical members of this archive and
stores every differing member in its own delta archive.

## Qualified scope

This result establishes reproducible compilation of the retained owned
component on AI395. It adds zero kernel component subject, guest or real
privileged-copy calls. Existing host campaign counts remain 1,149 HIA entries
and 42 host Linux reference calls for the continuation. Compiler bootstrap
qualification has its own retained executions and is not included in that
component count.

The required stack remains 72,880 bytes under the separate 262,144-byte
component profile. The original 65,536-byte standalone check, actual
integrated caller/image, live accounting, default syscall routing and full
Linux acceptance remain HOLD. GitHub Actions execution is a separate gate.
