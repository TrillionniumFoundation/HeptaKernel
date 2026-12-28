# Complete native string-search v2 evidence

The selected production result is the r2 native report identified in
`receipt.json`: 144,570 ordinary HIA calls, 143,122 original Linux C calls,
1,448 bounded refusals, and 845 separate guarded/alias/inaccessible-pointer
calls. The selected production total is 145,415 calls.

The complete archive preserves:

- The actual two-compilation production build, sealed-object admission,
  original artifacts, linked library and all five stack proofs.
- All ordinary and protected original records, both full source snapshots,
  original Linux C extraction and tool process outputs.
- The first complete campaign's original FAIL report and old sources, followed
  by the full accepted r2 repetition. The only repair was canonical tool paths.
- Both incorrect-implementation campaigns, separately attributed. The selected
  later campaign detects five wrong HIA variants through five actual calls.
- Fourteen saved-evidence refusal controls, their changed journals and results.
- Complete qualified Core and Disjoint compiler profiles, original 54-source
  production closure, direct host tool binaries, and current deliverable sources.

Every archive member has an original absolute path, exact size, SHA-256 and
mode in `manifest.json`. Members under `fs/` retain that path layout. `receipt.json`
links the exact accepted reports and keeps previous attempts separate.

Verify every retained byte without extraction or execution:

```sh
python3 -I -S -B validation/native-linux-string-search-v2-20261228/verify_capsule.py
```

The verifier checks archive identity, the exact member set, modes and full file
contents. This is byte-integrity verification and adds no execution credit.
For complete semantic replay, retain or restore the original absolute paths
inside an isolated environment, then run the original native reader's
`--verify-only` command. A fresh-path rebuild is described in
`docs/native-linux-string-search-v2.md`. The operating system and runtime shared
libraries are external dependencies; the archive does not claim a standalone VM.

This is an ordinary native component campaign. Guest executions are zero,
default runtime integration remains false and full Linux acceptance remains HOLD.

The exact xz archive is split into two numbered parts below 9 MB each. The
verifier joins their bytes in memory and checks the original archive identity.
