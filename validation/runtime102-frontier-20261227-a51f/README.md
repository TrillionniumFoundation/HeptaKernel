# Retained runtime102 workflow frontier, 2026-12-27

`snapshot-v3.json` maps all 83 current workflow targets to exact retained
evidence or an explicit outstanding state. It records 65 completed workflow
targets: 64 bound to the selected candidate and one independent reference
model. Eighteen targets remain outstanding. New103/104 integration and the
separate v8 lifecycle fixture transfer no credit to this graph.

The snapshot is reproduced by:

```bash
python -I -S -B tools/summarize_runtime102_frontier_20261227.py
```

The builder reads the original v2 snapshot and all accepted additional
receipts, preserves the exact 83-target workflow inventory, and independently
recounts the full Linux coverage file. Constructing the snapshot executes no
native code or guest and adds no test credit.

`original-runtime101-disk-init-runtime.mk` is the exact historical Makefile
from the original initial-stack source snapshot, SHA-256
`b8891e5125aefab0fb8bdbcb5482cb2c10f09217e7edf1ecb03100f70e23df1e`.
The current Makefile differs by one precisely checked command prefix: the
independent `vfs_path_stat_support.py` reference builder runs outside the
runtime consumer wrapper. This affects the separately qualified metadata
target. No previously completed target recipe was changed. The snapshot
retains both identities and the complete one-span inverse.

Full Linux acceptance is `HOLD`; workflow target counts are not a percentage
of the full kernel rewrite.
