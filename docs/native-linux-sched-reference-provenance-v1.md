# Frozen #439 original reference whole/excerpt/derived provenance

This read-only boundary ledger covers all 118 historical changed `tests/linux_reference/` files at fixed #439 head 04a4db27469ac88276579ac3066bc062f33157c2. It cross-checks the independently enumerated pinned upstream Linux tree (96,081 leaves, 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d), whose blob comparison reported seven complete upstream identities and 111 non-whole files. Non-whole alone is not a mismatch.

Machine checks use 44 existing local complete upstream source files, verified against their historic source locks (1,514,574 source bytes; no new upstream download), all 79 exact historical source-lock remote blobs, and every fixture's exact historical SHA/blob. The canonical original path/full blob/full source SHA is verified again from the lock data. Each exact extraction segment records fixture byte range/SHA, original file path, whole-source blob/SHA, original byte range and extract SHA. Explicit separators and profile-specific derived bytes are separately recorded, not misrepresented as original bytes.

| Classification | Frozen reference files |
|---|---:|
| Exact complete original whole blobs (independent tree matches) | 7 |
| Exact contiguous original excerpts | 61 |
| Concatenated/cropped exact excerpts | 49 |
| Profile-specialized derived excerpt | 1 |
| Unresolved or unexplained bytes/files | 0 |

Total exact original source bytes 86,244; seven explicit whitespace/LF separator bytes; seven explicit derived bytes. The derived bytes are a closing preprocessor directive intentionally synthesized by the previous locked arithmetic-profile extraction recipe. Its exact historical test remote blob and reconstruction are checked; the remainder is bound to original source ranges. The three cropped final expressions preserve all expression bytes from the original full file and use a separately recorded appended newline. Nine historical fixtures contain exact source ranges found in a separately already-locked full source outside their direct historical source-lock dependency graph; the ledger identifies those explicit supplemental static bindings, without implying the earlier lock already contained them.

```sh
python3 tools/audit_native_linux_sched_reference_provenance_v1.py \
  --original-bundle <44-original-files-by-canonical-upstream-path> --check
```

The machine ledger and original catalog can be reconstructed from the fixed source bytes and manifest. Four controls reject altered source blob, lock blob, whole-identity claim and missing fixture. This is source provenance only; no new native replay, source transformation acceptance claim, live scheduler/clock/task/runtime behavior, original kernel replacement, hosted CI or production deployment. Seven whole originals are seven reference files, not seven replaced source files; the 110 exact excerpts and one derived profile fixture are not complete original files or independent replacement coverage.
