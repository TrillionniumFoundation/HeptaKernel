# Actual pinned Linux headers_install export inventory

The first qualified member is [x86](x86/README.md): two actual upstream
headers_install executions have identical sets and bytes for all 1,025
installed headers, with immutable-source and generated-input provenance.
The complete original evidence is preserved. The machine-readable matrix
retains every one of the 21 labels derived from the pinned arch tree; other
labels are explicitly NOT_RUN_YET at this checkpoint and will be expanded.

The source input slice is materialized from exact immutable Git objects,
without relying on sparse working-tree file counts or expanding the full
checkout. Each member uses separate primary/replay build and install roots.
The qualified 2026-12-07 tracked-tree/path-candidate inventory is unchanged.

Installed headers are source exports, not resolved structure layouts, ioctl
or compat ABI semantics, driver coverage, or complete Linux implementation.
Both global completion flags remain false and no full-acceptance gate closes.
