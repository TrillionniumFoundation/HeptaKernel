# Bitmap source-family progress reconciliation

Seven completed component batches were present in the execution checkpoints but
absent from the source-family mappings. This change records their thirteen HIA
exports under the `lib` direct-leaf bucket and the `include/linux` subtree:
weight from an offset, weighted OR/XOR, copy/tail/extension, list parsing,
region allocation/release, remapping, and dynamic zero/fill/copy.

The [machine-readable increment](../../compatibility/native-linux-bitmap-family-progress-20261230.json)
binds every implementation, ABI, qualification commit, native receipt and observed
call count. Each source and receipt was checked against the exact parent Git
blob. The existing closure check verified every immutable source-family identity.
Only the two identified source-family rows change. Their state is `IN_PROGRESS`;
the implementation and native evidence lists gain seven entries each.

All 279 existing checkpoints, all 17 gates, all 422 syscall rows, source-tree
selection identities, and the false full-rewrite/inventory completion flags are
preserved. No existing implementation or evidence entry is removed. The change
records qualified component progress; it adds no native execution or guest-run
claim and does not promote a whole-family or default-runtime acceptance gate.
