# Static disjoint sibling-view compiler: retained native evidence

The original bootstrap and qualification campaigns passed before the executor
disconnected. The exact source commit, both original reports, generated HIA,
native executables, objects, complete memory observations and negative controls
were recovered intact. Publication uses those original results. A fresh source
binding review checks all 22 bootstrap and 51 qualification inputs after recovery;
every byte hash still matches.

The eight source files are public in checkpoint commit
`e38d9b76ca41511d44457c646cae9c7cec5ded06`. Their Git blob identities equal local
source commit `44d5e545cf65eed9d766732f9bc85fdbaa3f3e31`; the evidence receipt records
all eight Git and SHA-256 identities.

## Qualified result

| Observation | Result |
| --- | --- |
| Native compiler seed and three self-rebuilds | Four byte-identical executables |
| Native compiler SHA-256 | `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07` |
| Guarded complete-byte calls | 24 generic sibling calls and 8 unchanged scalar-provider calls |
| Compilation refusals | 42 |
| Old-profile decisions and output comparisons | 36, including old compiler self-rebuild |
| Native invalid-range cases | 13 |
| Empty sibling with runtime pointer wrap | Native SIGILL, as required |
| Dirty and repeatedly reused guarded compiler workspace | 10 native calls |
| Native-compiled compiler controls | 8 detected |
| Guest executions credited here | 0 |
| Full Linux acceptance | HOLD |

The unchanged scalar provider receives three disjoint subregions of one arena.
The campaign checks its complete arena against the independent VFS model for
ordinary, zero, negative and above-u32 offsets. The separate real iovec composition
is retained and admitted at SHA-256
`c0d62d2fccf47979bc4da0995abe97e3dc455c2b5211d3770cc1cf1b4fbc2db3`.
Its execution and Linux comparison belong to the separate iovec campaign.

## Proof and control boundaries

The new exception requires literal usize interval facts, checked end arithmetic,
the same immediate parent and unchanged allocation-root identity. It preserves
parent data-access restrictions until every child ends. Existing metadata-only
`buffer.len` observations remain allowed. Derived loans remain block-local and
cannot escape through returned views. Dynamic or otherwise unproven sibling
ranges cannot establish the new proof. Existing external-parameter disjointness
remains a caller precondition; this is not a runtime external-alias detector.

The eight compiled controls omit overlap checks, invent nonliteral facts, omit
constant-overflow checks, forge fresh allocation roots, omit live-parent-loan
checks, produce wrong native subview pointers, omit runtime range guards, or
retain stale proof slots between functions. Unsafe aliasing objects are detected
by erroneous compiler admission and are never executed. Pointer and range
lowering controls run inside isolated guarded processes and are detected from
native results and complete memory images.

## Retained files

`bootstrap-report.json` and `qualification-report.json` are unchanged originals.
`native-hia-static-disjoint-raw.tar.xz` contains all 731 regular files from the two
campaign directories and the eight exact source files. It includes the retained
admitted iovec source, all compiler controls, generated compiler source, native
executables and linked objects. `raw-manifest.json` binds every archive member;
every member was decompressed and checked again before publication.

`source-binding-review.json` records the post-recovery input comparison.
`evidence-receipt.json` binds the source identities, results and archive.
`SHA256SUMS` binds the files in this directory. The compiler extension preserves
the original HIALVW01 ABI and the existing gate capacities; it does not establish
a general ownership proof or full compiler correctness.
