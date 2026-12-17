# GRAPH98 original artifact recovery: source-only preparation

The original GRAPH98 CI completed successfully. This package prepares the existing data readers for that exact saved artifact. It does not download the artifact, restore or execute an archived program, repeat the linker, or run an image inspector or stack analyzer.

The retained original run is `50078267297`, job `154391703345`, at commit `88e380d228d54583482e43c4b52e879dbc755965`. Its eleven official steps report success. The official artifact is `17131385018`, 25,671,912 bytes, SHA256 `a5efdb02ae89d8d36f3792b861b85fd54bd5bd64ad4aa0188cea7dae31287f8e`. Those are the original API observations. No whole-ZIP read or image byte qualification is claimed here.

## Source changes

The ZIP reader is `10c8c3f21bc79a264e69d7bc3240c2aa6534cce0`, 7,296 bytes. Its only change from original `6f2112ceb354d2e7808b963c6c6a3d2df682800f` adds `.elf` to the existing suffix list for saving inert members of at most 4 MiB. Its whole-download identity checks, safe regular-member checks, full CRC/length/hash reads, original 2 GiB expanded-ZIP budget, existing timeout, private transfer handling and failure handling are unchanged.

The inner reader is `2d42327f2a1877eb689a6f2ac20c449fec919f48`, 9,252 bytes. Two complete literal patches reproduce original `70352ee6a1765f2687dfb438b4267a7b7d54f512` in reverse. The first requires the exact key `graph98` before making a new output directory. The second adds the actual seven-group layout and original report identities. All five existing byte, path, write and archive inspection definitions are unchanged, including the original 128 MiB per-expanded-archive limit.

The new branch does not use the READ/ADD/FOLD four-layer assumptions. It binds original manifest `ab767635dfba8b06aa2bb887d2a696963e0d549f` and original parent `7a58df026cf670ba20e9028a2cc0d54462a70599`. It requires exactly the original 49 outer names, the seven actual nested groups, every original group manifest and complete member set, both the original `run/` copy and retained `groups/{label}/` packing copy, and their modes and full identities.

The complete before/after text for all three edits is in `source-relation.json`. No Python AST, syntax execution, fixture enumeration, HIA interpreter, archived helper, compiler or target was run during this preparation.

## Exact archive layout

| Nested group | Regular files | Original payload bytes |
|---|---:|---:|
| environment | 24 | 7,017,101 |
| restored-objects-a | 64 | 1,763,640 |
| restored-objects-b | 36 | 1,118,576 |
| restored-other | 9 | 1,445,939 |
| graph-objects-a | 64 | 1,764,784 |
| graph-objects-b | 34 | 877,048 |
| graph-other | 15 | 6,282,402 |
| Total nested originals | 246 | 20,269,490 |

The outer tar has 49 regular members: 30 fixed source inputs, four original invocation/stream files, the parent receipt, and two transport files for each of the seven nested groups. Its ZIP copy prefix is `packet/`. Nested member names already retain their complete original run-relative paths; their ZIP prefixes are `run/` and `groups/{label}/`.

The retained original layout reports 281 original run files, 246 packing copies, 49 packet copies and three root transport files, for 579 original physical task files. Pure table arithmetic gives 60,724,797 bytes across those reported physical files. These are consistency checks against the original manifests, not a newly observed ZIP inventory.

The original collector's full logical charge, including the parent report, the complete old 9,308,160-byte tar and 5,397,320 bytes of environment-alias charge, is 39,276,507 bytes. It remains below the unchanged 134,217,728-byte global cap, with 94,941,221 bytes available. No 96-member, 64 MiB member, 128 MiB archive, or 24 MiB log limit was changed.

## Original report cross-check

The complete ten retained raw API/log/report files were freshly read and hashed: 1,883,807 bytes. Their report identities and interfaces agree with the exact source closure:

- The 111 runtime input roles agree between the frozen catalog, restoration receipt and original graph report.
- The original 98 candidate object roles preserve their exact order and identities. They report 109 ELF exports, 93 import records and 130 external CALL relocations. The 109 ELF exports include 92 typed metadata exports and 17 original terminal exports without typed metadata; no extra metadata entries were invented.
- The original graph child has a 600-second limit, one start, exit 0 and reported elapsed time 0.164066 seconds. Its isolated Python command and empty PATH remain the original ones.
- The fixed `/usr/bin/x86_64-linux-gnu-ld.bfd` invocation has the original 60-second limit, one call, exit 0 and reported time 0.007555 seconds. Its original SHA256 is `d2766988b6a1b1d1518cdc09242e726d1f24e151e16410ada3092b11ffd9081b`.
- The environment receipt reports 26 requested paths represented by 16 canonical paths. Twenty-five immutable requested identities match the original preflight; the current dpkg status is recorded separately and its twelve required package versions agree. The observed system linker identity and mode match the hardcoded original path. This inventory does not trace actual dynamic-loader selection.
- The graph reports 113 output files including its original report. All identities and modes in those tables agree with the parent tables.

The original image is reported as 2,583,256 bytes, Git `715476d57d8c4d29ccd985b0c5320c678a0f9e28`, SHA256 `9ffcb0e4cfac5411724bf8b1d44b92915798340550d182a6264526ae7e0850df`. That complete binary has not been read in this preparation. The new suffix selection will preserve `selected/run/graph/analysis.elf` and its matching packing copy if the later exact ZIP recovery passes.

## Later recovery and qualification remain separate

A fresh task destination and authorized connector transfer descriptor are still pending. This package has no signed URL, no file-reference guess, no running process and no CI activation. The future input shape is specified in `source-plan.json`; a reviewer must bind the actual file reference before any data download.

After the complete ZIP, outer gzip/tar, all seven nested archives and every original member have been read, the raw reports, objects, streams, environment and image may be reviewed as original bytes. A separate independent ELF review must reconstruct the whole text, all relocated CALL operands, all four metadata sections and both symbol tables. No future byte review may treat the report's image identity alone as proof that the image was read.

The existing eleven pending stack constants are untouched. Image review, post-link inspection, objdump, Analyzer and five-root stack results remain null. Runtime activation is false and full Linux acceptance remains HOLD.
