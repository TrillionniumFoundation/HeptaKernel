# Public wrapper checker revision 02: retained first failure

## Outcome

The one authorized revision 02 invocation ended with **exit 1**. Its original terminal is `b0d49e`, elapsed 0.673244758 seconds, with no session and no polls. The initial return is also the terminal return. Gate `ce0908523a60db07bced6d9aeaa45c9c546dddc9` is consumed. This version has not been retried.

The checker admitted all **41 complete files** and retained all **41 complete afterreads**. The original `afterread_errors` array is empty. A small comparison of the saved JSON also confirms exact equality of every original before/after receipt, retaining integer lexemes for inode and nanosecond fields. This successful preservation does not turn the failed checker invocation into a successful wrapper result.

## Original failure and reached scope

The complete original first failure is a `ValueError` with message `133 unique authoring functions`. Its stack is preserved in `failure.json` and `original-execution.json`:

- `main`, line 783, calls `analyze(raws)`.
- `analyze`, line 653, calls `bind_lowering(raws, data)`.
- `bind_lowering`, line 243, passes the fixed compiler template into `py_definitions`.
- `py_definitions`, line 213, requires 133 unique authoring functions.
- `require`, line 45, raises the recorded exception.

The frozen program calls `bind_lowering` before `bind_saved`, any per-object wrapper decoder or ABI relation, and the three finite predicate controls. Consequently there was **one entered analysis, zero completed analyses, and zero finite controls**. No wrapper byte relation, private-entry relation or public ABI claim was established by this invocation. It supplies no wrapper counterexample.

The immutable compiler template contains 132 unique top-level definitions. The immutable numeric expansion contains 133, with the sole added `keyword` definition immediately after `is_word`. The template has one complete `KEYWORD_FUNCTION` placeholder line. Removing only the numeric `keyword` from the ordered name list recovers the complete template order. The construction receipt maps `keyword` to `f33`. Its HIA shape remains 133 functions, 1,847 blocks and 9,560 operations. None of the 23 selected complete lowering definitions is `is_word` or `keyword`.

These are newly inspected fixed-source text facts, recorded in `source-count-diagnosis.json`; no compiler, constructor, AST parser or author function was called to obtain them. The original checker incorrectly applies one 133-definition assertion to both kinds of authoring source. Any corrected revision requires its own immutable source, plan, recipe, peer and gate. This packet does not authorize it.

## Whole original custody

The original process wrote only `data-01/begin.json` and `data-01/failure.json`. The successful `wrapper-data-result.json` and `admission-failure.json` were absent during the new capture. Original stdout is empty; original stderr is exactly 64 bytes:

```text
{"status": "FAILED", "error": "133 unique authoring functions"}
```

A separate new bounded read-only preservation program ended as `b2c101`, exit 0. It opened the three fixed source/control files and four existing output files as ordinary data, for seven complete stable reads and 212,089 bytes. It emitted one complete 112,624-character JSON capture. The complete invocation, complete initial/terminal return and complete capture stdout are retained in `capture-original.json`, including Base64 for all four original output files. No output member was executed. File modes and stable stat fields are recorded as observed; atime is deliberately excluded because reads may change it.

Every leaf listed in the manifest was created as an immutable Git blob and read back in full. The source, manifest, recipe and authorization remain the already published originals:

| Role | Git identity |
| --- | --- |
| Checker | `dfa4412b1e30f847a93d912b14782d20d5359a98` |
| Manifest | `4b322a3728c30526d63675f6f231b30e83e99ad0` |
| Recipe | `6b70c22a8581c3b32a9d1537037f7060f4d8c9d3` |
| First gate | `ce0908523a60db07bced6d9aeaa45c9c546dddc9` |
| Adopted copy-only preparation READY | `ef9131a7c31d0078ea4192b2bf7cf6e4fb23ea4d` |

## Retained boundaries

There were no old decoder, old author checker, compiler, HIA execution, CPU emulator, target, native owner, loader, device or guest calls. There was no separate AST call and no ref write. The nine public wrappers remain pending. Existing private-function byte relationships retain their previous scope; the seven other complete private `f0` bodies remain unproved. Normal completion, physical separation, external ABI preservation, asynchronous interference, CET and whole-system obligations have not been relaxed.
