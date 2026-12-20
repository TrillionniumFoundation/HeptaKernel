# Runtime99 integration staging

This candidate combines main `63a0859c37fa9f463363284a5dfbea86e35cdbe0` and runtime99 publication `afbb52f930511e4610069fdd5de1beb42844a553`, using common ancestor `099d5aba297a7d7ff5bb0187370c598c1d3c064f`.

It imports 107 nonconflicting runtime99 paths byte for byte and preserves all 282 main-only paths. The sole overlapping file, `README.md`, retains main's version in this isolated branch. All 522 original qualified runtime99 source rows match the merged Git tree.

The original qualification remains attributed to source `1a47a199ed1b5ce18fbaff0a34fcb5c983d90c51`, tree `e9d9c5a8b0bdd327bcb27ae4f367e4bcf1fb5691`: 99 native objects, 29 assembly call sites, 32 campaigns and 42 actual guest boots. The original 542-member qualification/source archive and independent review are preserved unchanged.

| Original stack | Measured | Required (`3 x bound + 4096`) | Configured |
| --- | ---: | ---: | ---: |
| Boot | 20,320 | 65,056 | 65,536 |
| Callback finish | 55,984 | 172,048 | 262,144 |
| Fault | 3,984 | 16,048 | 16,384 |
| Syscall exit | 55,984 | 172,048 | 262,144 |

`compatibility/runtime99-main-integration.json` records all source identities, imported paths, main-only paths, original counts and stack details. Preparation used complete canonical Git tree comparisons through the GitHub connector. The local checker has been prepared but not executed in this environment:

```sh
python3 -I -S -B tools/check_runtime99_main_integration.py
```

It reads source and archive bytes, without importing project modules or executing archived programs. A source-preservation PASS grants no new runtime execution or qualification credit.

## Remaining combined integration gate

The existing main mapping binder `tests/default_task_workspace_mapping_boot_binding.py` pins the runtime97 complete boot source. Runtime99 keeps its data tail and constants but changes executable text. Preserving those old files does not make the combined mapping build pass: it requires an explicit versioned boot binding and fresh relocatable-layout checks. The historical retirement-owner inventory also retains its own original boot-source identity. This isolated branch does not claim a qualified combined mapping/retirement build and is not ready to promote as that combined result.

The new integration itself adds zero compiler invocations, native entries and guest boots. Runtime100/101/102, the separate 82-target matrix and whole-Linux behavior are not qualified by this merge. The original archive does not contain every generated native object, image and trace journal from every runtime99 campaign; that remains a separately documented collection boundary. Full Linux acceptance remains **HOLD**.
