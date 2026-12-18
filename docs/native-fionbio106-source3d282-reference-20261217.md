# Source3d282: exact freeze, independent review, and fresh Linux references

This checkpoint preserves execution evidence for source commit `3d282b5fc6bad2127f00188ec6ce27c4be43793a`, tree `6a8c729a4330614982f5e426e0e82cc92aabe204`. It changes no frozen runtime source. The first complete native build for this source is running under job `1a286a6e7a4-774e-3bba`; no complete build, original102 matrix, FIONBIO guest campaign, or retained NONBLOCK guest campaign is claimed by this checkpoint.

## Exact source identity and the retained controller failure

All3,037 staged files match the candidate Git leaf identities, byte lengths and modes. The released source freezer saved its complete record and reread it successfully. The record identifies617 runtime source paths and550 native source paths.

Initial controller54, job `1a286a25a7a-774e-3b7a`, exited1 because its outer wrapper still expected616/549. The producer had already reported EXACT_SOURCE_FREEZE_PASS and a successful complete saved readback. No native build was started and the runtime output directory was empty. The original stage status, stdout, stderr, pipeline summary and source-freeze bytes are retained unchanged.

The equal-scope review compares the earlier final46 freezer record with the new freezer record. Both source-path sets gained exactly `tools/freeze_disk_init_fionbio_source.py`, with no removed path. The existing source collector includes __main__ when its file is inside the source root, so installing the freezer inside ROOT/tools accounts for the extra input. The initial diagnostic55 also examined a compiled native report; that report's dynamic source-input set has a different scope from the freezer's native_source_paths and is not used as an equality claim.

The separate56 controller preserved the initial failure, checked the exact difference and the empty native output, and reran the original freezer CLI in verify-only mode. That revalidation exited0 in59.829 seconds with all3,037 files,617 runtime paths and550 native paths bound. It then started the original fresh-build.py and its original complete ensure plus independent verify sequence. The original internal limits and failure records remain unchanged.

## Actual fixed Linux references

Job `1a286a73618-774e-3bbe` exited0 with durable complete output and empty stderr. Its inner reference execution took37.425 seconds. It reused and reread the exact retained kernel and its15 retained build artifacts; it built no new Linux kernel and executed no HIA guest.

The original604 NONBLOCK cases passed, with1,208 host and2,416 pinned-Linux tested syscall observations. Full saved readback covered all3,624 observations and16 corruption controls. The original222 CLOEXEC cases also passed; full saved readback checked738 raw ioctl observations. Both campaigns include PC and Q35 pinned-Linux boots, preserve runtime_qualified=false and leave the frozen source unchanged.

The references are attached to the actual3d282 source root. Their reports retain their original schemas and complete raw observations; summaries do not replace the raw files.

## Complete preserved originals

The archive contains107 members representing23,985,670 original bytes, including the full NONBLOCK and CLOEXEC reports and observations, the exact source freeze, Git manifest, namespace layout, original controller54 failure records and successful source revalidation. Every member was reopened and hash-checked after archiving, and every original file was reread unchanged. The archive is904,136 bytes with SHA256 `7652150540d5e20cbc9a68ef89f696a13940229b72404da98204ed8abbe053b6`.

A prepared driver for the original NONBLOCK ordinary, pinned and DUPFD histories is included as source only. It now binds all five adapters directly to the frozen candidate and checks the exact current runtime and source-freeze identities before execution. It has not been launched. A complete build and the original execution gates remain required. Whole-Linux acceptance remains **HOLD**.
