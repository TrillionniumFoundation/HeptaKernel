# Cached getrusage observers: completed local evidence

The qualified package is `qualified-r2/`. Its creation and a separate
archive-only CLI readback both passed. The archive contains 1,801 regular file
members, representing 152,538,192 uncompressed bytes. Every member was read
back completely and checked against its declared size and SHA256. The six
saved observer replays also passed, with unchanged report identities and no
new native, Linux or guest calls.

| Fresh execution evidence | Count |
|---|---:|
| Complete mapped-copyout host campaign | 409 |
| Complete captured-frame host campaign | 231 |
| Mapped-copyout reference comparison, native entries | 54 |
| Captured-frame reference comparison, native entries | 72 |
| Total fresh native entries | 766 |
| Newly observed host Linux getrusage calls | 21 |
| Linux observations reused by the frame comparison | 21, with no new execution credit |

The 640 complete host campaign entries and 126 reference entries are counted
separately. The previously published archive retains its own 126 native and
21 Linux observations; those counts are not transferred to this package.
Original interrupted r1/r2/r3 campaigns receive zero complete-campaign credit.
Their checkpoint records and surviving hash-bound observations are retained.
The reset-lost r1 output paths remain explicitly unavailable.

The package retains all 119 current source inputs, both exact production
graphs, saved inputs, complete observations, and the original 80-file
core/disjoint compiler custody. Whole-object and linked-library equality with
the earlier original observer builds is recorded separately inside the
archive. The cache stores only import heads derived from immutable complete
source bytes. Fresh file reads, closure probes and membership checks,
critical AST checks, input comparisons, all cases and execution observations
remain in the new observer version.

`equivalence.json` records the implementation's six equivalence controls.
The independent 12-control review is retained inside the archive.
`packaging-review.json` records the independent read-only packager/Make/CI
review; its exact bytes were copied after package creation. `cached-ci-static.json`
records static CI verification. The new workflow has 122 exact source trigger
and Git receipt paths, unchanged action/compiler pins, complete 409/231 case
plans, and all six saved replays. **Remote CI execution is still pending in
this checkpoint.**

## Failed initial packaging attempt

`qualified/` is the initial failed packaging attempt, not a second successful
campaign. Its final validator rejected a Python executable path discrepancy:
the command used the interpreter symlink path, while its identity record used
the resolved path. The cached packager was corrected to record and execute
the same resolved interpreter path. This did not change native inputs or run
new subjects. `failed-packaging-attempt.json` records the exact comparison.

The failed receipt, manifest, original packager source, and all six replay
receipts/stdout/stderr files are published unchanged. The duplicate initial
compressed archive remains local; its size and SHA256 are retained. The final
archive preserves every original evidence member unchanged. Only the
packager source and six command-identity replay receipts differ, and the final
archive adds the original failure record. The failed attempt receives zero
additional execution or qualification credit.

## Verify and scope

```sh
python3 -I -S -B tools/pack_task_getrusage_cached_evidence_v1.py \
  --verify-only validation/getrusage-cached-observers-v1-20261220/qualified-r2
```

Archive-only verification checks the complete compressed membership and all
saved receipt relationships without running native subjects. Running the
strict saved observers additionally requires their original paths, runtime,
tool identities and declared sources. Runtime binaries and shared libraries
beyond the declared core/disjoint compiler custody are not bundled.

This checkpoint qualifies these finite component observations. It does not
qualify default kernel routing, live scheduler accounting, real guest
usercopy, or whole-kernel Linux compatibility. Full Linux acceptance remains
**HOLD**. The new cached version has its own report schemas and provenance;
no successful original-version campaign is inferred from these results.
