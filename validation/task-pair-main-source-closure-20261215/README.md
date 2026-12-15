# Task-pair main adoption: exact source-closure review

This is a read-only comparison of main `10c363047c13fc5bdb9960de4d361cd9133ea8d2` (tree `a70fa8d3d6c840a696be3c41ca0bb8c5809dd357`) and the qualified normal task-pair source `c57f751c6952120d2e9f5f86ba6ff16d7e4659ba` (tree `9e764104e98188c173e142346ce620863345910b`). It adds no implementation, changes no coverage status, and performs no subject, compiler, guest or Python authoring execution.

The actual bounded qualification remains [run 49436079708](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49436079708), at c57. Its original full evidence is in `b743cff3a046b2009e3850345e161bd8397c9482`. This review does not relabel that execution as a main run.

## Complete two-tree result

Both recursive Git tree responses are complete, with `truncated=false`. The comparison uses all 6,120 distinct file paths, preserving Git blob identity, mode and byte size. It does not use a three-dot history diff to infer what currently exists on main.

| File relation | Count |
| --- | ---: |
| Shared paths | 5,734 |
| Shared paths with identical blob and mode | 5,732 |
| Shared changed paths | 2 |
| Candidate-only files | 140 |
| Main-only files | 246 |

The two changed shared paths are README.md and docs/implementation-status.md, both outside the component/image/observation closure. All 246 main-only files must be retained, including later TLS implementation and evidence. Candidate-only files comprise exactly 16 implementation/workflow/doc files and 124 validation files. A whole-tree replacement would discard later main work.

## Exact source inventories

| Closure | Total | Already on main, identical | Missing additions | Shared changes |
| --- | ---: | ---: | ---: | ---: |
| Ordinary native component | 175 | 171 | 4 | 0 |
| Complete static image | 203 | 192 | 11 | 0 |
| Normal guest observation | 208 | 192 | 16 | 0 |

The inventories are complete in the three inventory JSON files. Image membership is independently reconstructed as the preserved 175-entry native inventory plus the current image ABI's original inputs/core providers and seven explicit image additions. It equals the historical 203-path image inventory. The five explicit observer additions produce exactly 208 paths. Every current identity comes from the pinned c57 and main Git trees.

The historical static path inventory predates the first JSON-order correction. Its old builder blob `bf6c9bd3c87087b23f4c19545fc48e015a7f24b4` and checker blob `eca34f49f0ca058acd52b39e5acdcfb6fa370b4a` are not adopted. The exact current blobs are `f216f3d3c0a66602177e21544a795d8e1e385cdc` and `02c42b8c364d1b6d7e1982565c6f6082e6f96cfa`. This distinction is retained in the row data.

SHA256 provenance is explicit: directly reread current files use their current byte hashes; other retained identities use the existing qualified custody SHA256 only after exact current Git blob and size equality. No stale historical hash is substituted for a changed current file.

## Dynamic closure surfaces

The unchanged borrowed-view bootstrap functions enumerate `compatibility/*toolchain-lock.json`. Both trees have the same 16 matching root-level files, all with identical identities. The later nested TLS lock does not match that glob.

The native source closure recursively resolves static Python Import/ImportFrom names against repository, tools and tests locations. All 144 Python files in the native closure were fully read: 2,002,713 UTF-8 bytes. Their current SHA256 and Git blobs equal the preserved native source-custody entries. Of these, 143 already exist identically on main; the one new task-pair caller builder is explicitly listed as absent rather than claimed as an existing main file.

Main introduces 15 Python module filenames not present in c57. None of their exact module basename tokens occurs anywhere in those 144 files. The seven additional image/observer Python files were also read and have no such occurrence. Since the unchanged traversal resolves literal static import module names, these new files cannot add an import edge for this fixed source set. This is a conservative text/source-algorithm proof; no Python AST or producer code was executed.

## Safe integration boundary

`added-implementation-files.json` lists the exact 16 candidate blobs, modes, byte sizes and SHA256 values. Appending those files plus separately selected evidence preserves all 192 shared closure inputs. It needs no replacement of an existing implementation file, lock, provider, source limit or stack checker.

The new integration HEAD must still run the complete normal workflow with both boards and all eight cases: 16 boots, 120 actual owner entries, 56 returns and 104 complete trace rows, with the original four-stack policy and full source/output replay. A source-identical earlier run is useful evidence; its `source_commit` must never be rewritten to claim a fresh integration execution.

The conclusion is pinned to these two commits. A subsequent shared-file edit, new root-level matching lock, changed import resolution, or alteration of the 16 adopted blobs requires re-enumeration and fresh complete qualification. No filtered run, deliberate fault or extra exception experiment is part of this review.

Even a successful fresh run qualifies only the isolated bounded task pair. Default wait4, fork, physical resource reclamation, slot reuse, a general scheduler and general usercopy remain outside that qualification.
