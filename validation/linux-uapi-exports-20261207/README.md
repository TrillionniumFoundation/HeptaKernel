# Actual pinned Linux headers_install export inventory

WIP: this checkpoint does not claim an export qualification yet.

The planned host-only campaign executes upstream make headers_install at the
fixed Linux 7.3.4 commit, starting with x86 and then every architecture label
derived from the pinned arch tree. Each architecture uses isolated build and
installation directories. Complete original commands, output bytes, digests,
source identity and generated-header provenance will be retained. A separate
clean replay will compare actual installed header sets and bytes.

The source input slice will be materialized from exact immutable Git objects,
without expanding the entire checkout or relying on current sparse-worktree
file counts. Upstream failures or unsupported targets will remain explicit.

The qualified 2026-12-07 tracked-tree/path-candidate inventory remains unchanged.
Installed headers are source exports, not resolved structure layouts, ioctl or
compat ABI semantics, driver coverage, or complete Linux implementation.
Both global completion flags remain false and all full-acceptance gates open.
