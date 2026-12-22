# Single-coordinator cold CI and offline controls

This adds only `.github/workflows/native-ext2-dir-emit-batch.yml`. All 73 already published source inputs match their actual Git blobs at `c00f650fabd5822ed4ec6f4969a5008ed951886b`; the new workflow is the 74th input. The workflow reproduces Core, Kernel, Scalar, Views, Subviews and Disjoint through their original bootstrap CLIs, then executes the original single-HIA coordinator native campaign and saved native replay.

This packet records offline controls. It is not a hosted execution result. No HIA compiler, native owner or guest was started by these controls. The original host campaign's 220 coordinator calls, three mutant calls and four gate calls per new/saved run remain separate evidence. The new CI must produce its own actual counts.

## Fixed tools and complete records

Core uses the Hepta authoring commit `f33d8da316de8fdf27b504371f1a5310997ff548`; Kernel uses `565ee9bb13c06e6aaf748611747617379b76c4c2`. Actions also use fixed commit revisions. The Kernel entry is the published checked wrapper, retaining the unchanged release bootstrap and all original qualification gates. Scalar, Views, Subviews and Disjoint retain the original Kernel producer argument. No candidate, lock refresh or qualification-only mode is introduced.

Each command retains original argv, working directory, budget, both streams, exit code and timing. Each bootstrap has a 600-second budget, record controls 300 seconds, and native/saved consumers 600 seconds each. The job limit is 120 minutes. Concurrency never cancels an existing run. Triggers cover all current source inputs and the new workflow.

The source snapshot uses one buffer for each copy and receipt, followed by full source and copy rereads. It contains the native consumer's 71 original inputs plus three invocation/workflow files. The final source check binds the original input receipt hash through a GitHub step output, then checks all source bytes, all three repository commits and complete Git trees again. Original command and native failures remain authoritative. The always-run archive reads every member byte, mode, relative link and complete inventory. A separate always-run fallback retains raw partial output if full archival fails.

## Eight actual offline controls

1. YAML policy, pinned actions, three fixed checkouts, bounded triggers and no cancellation.
2. Six exact bootstrap command lines against their original parser flags, plus the real native/saved CLI. Saved mode carries no compiler arguments.
3. Thirteen actual `bash -n` checks and parsing of all five embedded Python blocks.
4. Actual execution of the source snapshot prefix, full 74-file copy/identity equality, original native contract author checks and complete trigger coverage.
5. Real Python success and exit-7 programs through the exact stage wrapper, preserving both streams and exact status.
6. A real one-second GNU timeout, exit 124, partial stdout and KeyboardInterrupt stderr.
7. A successful final source-readback fixture using three actual small Git repositories, followed by changed-source and changed-receipt refusals. These are explicitly synthetic repository fixtures with no upstream qualification claim.
8. Actual complete archive/readback over byte, mode, empty-file, directory and relative-link inputs, followed by refusal of a link escaping the simulated CI-output root.

The second cohort passed all eight on Python 3.12.16 and PyYAML 6.0.3. The first cohort passed six and failed two because its test fixture omitted the stage wrapper's logs parent directory. The real workflow already creates that directory. Both original streams and reports remain. The second cohort changes only that fixture preparation line; the workflow is byte-identical across both.

The archive contains both cohorts and all captured sources. Its four test symlinks resolve inside the complete evidence packet. The rejected links escape only the smaller simulated output directories. Full outer member bytes, modes, safe link targets and inventory are checked against the original local inputs. Packing adds zero HIA compilation, native execution or guest credit.
## Independent publication review

The root reviewer reread all 1,172 archive members and checked complete file bytes, modes, relative symlink targets and inventory against the retained originals. It checked all 74 captured source copies, all 21 original child command records, and the actual success, exit-7 and timeout-124 stage streams. The earlier six-pass/two-fail cohort remains intact beside the final eight-pass cohort.

A fresh, untruncated GitHub tree at `8b1906cc419acf79ca8b49fe5234bf4c800e11f2` independently binds all 73 existing inputs to their current published Git blobs. The workflow is the sole new source input. The original bootstrap and native sources are unchanged. This review executed no compiler, native code or guest; a hosted result is still pending at publication. `root-review.json`, `root-current-source-binding.json` and `root-review.py` retain the exact independent observations and review program.
