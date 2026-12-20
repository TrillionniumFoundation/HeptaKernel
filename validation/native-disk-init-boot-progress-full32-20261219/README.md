# Runtime99: original full 32-campaign qualification

The original four runtime99 workflow steps completed successfully on source
`1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51`, tree
`e9d9c5a8b0bdd327bcb27ae4f367e4bcf1fb5691`. All 32 campaign reports passed.
The authoritative process receipt confirms exit 0, complete durable output,
and no timeout or cancellation for job `1a290eac417-774e-a5a1`.

| Original qualification result | Value |
| --- | ---: |
| Native objects | 99 |
| Assembly call sites | 29 |
| Original campaigns | 32 |
| Actual guest boots | 42 |
| New boot-progress production call sites | 3 |
| Retained import-prepare phase4 call sites | 1 |
| Newly added phase4 progress calls | 0 |
| Original workflow steps returning exit 0 | 4 |
| Elapsed execution | 7,909.468 seconds (131.82 minutes) |
| Original job budget | 180 minutes |

The six guest campaigns account for 12 + 6 + 12 + 4 + 4 + 4 = 42 boots.
The existing 27- and 30-campaign aggregates remain preserved within the
32-campaign result. The original standalone component report retains its
limited qualification scope. Three actual progress calls and the separately
qualified import-prepare phase4 boundary establish the four boot boundaries;
this evidence does not claim four new progress calls.

## Original execution and identity

The execution used the original four shell steps from
`.github/workflows/native-disk-init-import-prepare.yml` at the tested source.
Only the first step's 14 compiler/emulator argument paths were substituted
with already qualified local producers. The other three shell bodies are
unchanged. All original test counts, rejection controls, stack limits, and
workflow time limits remained in force.

The twelve already qualified compiler profiles were reused read-only. This
is a local execution of the original workflow steps, not a claim that fresh
compiler bootstraps or an entire GitHub Actions workflow ran in this job.
All 103 recorded producer artifacts match before and after; the collection
utility also reread their final bytes. QEMU's original executable SHA-256 is
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.

The builder context enumerated 517 source files. Qualification imports added
five explicitly named source files, yielding the original frozen 522-file
inventory. Every path and byte sequence matches the canonical Git blob at
the tested commit. The driver lived outside the checkout, so it did not
enter the product source inventory.

The full original qualification report is 54,109,061 bytes, SHA-256
`68d7f13290502ebd43e30fa04cdeaaeedaffb37a6cf6fda46142297a0a9f5b0b`.
All 32 embedded reports reserialize to their individual original receipt
sizes and SHA-256 values; `embedded-campaign-readback.json` records them.

## Retained package

`qualification-and-source-evidence.tar.gz` contains 542 regular files:
the 522 exact frozen source copies and 20 original qualification,
orchestration, source-inventory, producer-snapshot, and log records. It
includes the complete 54 MB qualification report, the original driver and
plan, all four scripts and their stdout/stderr, and the final original
driver status. `archive-manifest.json` identifies every member.

| Exact original artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Gzip archive | 5,628,717 | `2561f440350564771201bb835ff66c48016ed5fd4c9a02a4ddcb7eb2b405b0e5` |
| Original manifest | 145,976 | `9d5148449e238afcfa765582807097b35522780acaa32c2f75c137f8d29803e7` |
| Uncompressed tar | 65,361,920 | `c42f7047a6d8178299fb109b172d08432c9f599dce92f9cc8a64678316c17193` |

For efficient transfer, the 20 original evidence files were returned in a
lossless priority package, and the 522 already verified source blobs were
read from the exact original Git commit. Deterministic reconstruction then
reproduced both the remote original gzip and manifest byte for byte,
including the whole-file identities above. This was exact reconstruction,
not a claim that the entire gzip was downloaded. The recorded reconstruction
and independent readbacks are retained alongside the package.

The package includes full qualification reports and source custody. It does
not include every generated image, native object, and trace journal from
every campaign. Those raw outputs remain in the unchanged remote checkout
under `/home/qq/heptakernel-runtime99-951e7f116f9f`; a broader raw-output
archive is a separate collection task.

## Independent checks and replay

The root review separately verified all 522 canonical source blobs, the
four workflow shell bodies, the original path substitutions, all script
and log identities, the 32 PASS reports, the 42-boot sum, the four recorded
stack bounds and their original `3x + 4096` policy, the 103 producer rows,
and the authoritative successful terminal receipt. Its original JSON is
134,644 bytes, SHA-256
`afdfd4480fa5d12aff4b44c79851cbd1215c1069eb4099535b17935655ddfcf9`;
the original `root_independent_review.py` is retained unchanged.

Run the self-contained byte verifier from a repository containing the
tested commit:

```sh
python3 -B validation/native-disk-init-boot-progress-full32-20261219/verify_archive.py --git-root .
```

Without `--git-root`, the same script verifies the archive, every member,
all source blob identities, the 32 original embedded report identities,
producer snapshots, original scripts/logs, and the terminal receipt. The
optional Git argument additionally checks all source paths against the
exact tested Git tree. The saved successful run is `archive-readback.json`.

To repeat the root's broader review, first run the byte verifier, extract
the validated archive into a fresh `priority-originals/` directory, and
place the retained `original-launch.json` and `terminal-status.json` beside
that directory. Then run the unchanged script with `--evidence` pointing
to its parent, `--repo` pointing to a checkout containing the tested Git
objects, and `--output` pointing to a new report. This independent script
requires PyYAML. Neither readback compiles or executes the kernel, and
neither reruns the image stack checker.

## Qualification boundary

`boot_progress_runtime_qualified` is true for the original fixed runtime99
image. `complete_runtime_matrix_qualified` remains false,
`full_linux_acceptance` remains `HOLD`, and `full_hia_rewrite_complete`
remains false. This evidence does not qualify runtime100 or the separate
82-target matrix. Publishing this evidence adds no compiler invocation,
native entry, or guest boot and does not change the tested source commit.
