# Native dense-seek actual-exec guest evidence

This directory retains the complete successful first QEMU campaign for
`tests/test_guest_native_vfs_dense_seek.py`. Full Linux acceptance is **HOLD**.

The campaign executes four real file-backed exec guests: production PC/Q35
both pass, and the separately compiled, normally returning incorrect
`SEEK_HOLE` provider is detected on both boards. The identical 3504-byte ELF
also executes successfully on Linux 6.18.64. Exact scope and the independent
state/control argument are in
[the component document](../../docs/native-vfs-dense-seek-guest.md).

| File | Contents |
|---|---|
| `receipt.json` | Compact results, source identities, archive/index/report hashes and explicit limitations |
| `report.json.gz` | Byte-exact compressed original final report |
| `complete-evidence-manifest.json.gz` | Every archive member's path, bytes, SHA256 and permission mode |
| `complete-evidence.tar.xz` | Complete original execution tree, log and 225-file pristine source snapshot |

The archive has three namespaces:

- `execution/` preserves the complete original output directory, including
  both reports, all raw logs/frames/stages/traces, kernel and ELF binaries,
  native compiler outputs, complete model states, sealed-link receipts,
  actual Linux reference, separate controls and the derived worker workspace.
- `execution.log` preserves the original external command's complete output.
- `inputs/` preserves 225 pristine source inputs: the 220 files frozen by the
  guest report and five additional provider files frozen by the nested native
  builder. Every hash is checked against its unchanged qualified receipt.
  These include the dense-seek and flags providers, unified router/builder
  and source-binding modules from the coherent composition.

Original bytes and permission modes are retained. The archive normalizes
owner/time metadata only. Every member was reread after compression and checked
against the index, and all original files were reread unchanged afterwards.
No historical output or successful receipt was edited to create this package.

The guest code commit records only the new harness and Make include. Its
parent commit does not contain all separately developed provider dependencies;
the archived source snapshot identifies the exact tested composition without
claiming otherwise. Absolute paths in original receipts describe the original
run. Their archived counterparts use the namespaces above.

For standalone source recovery, extract into a new directory, copy
`execution/workspace/arch`, `src`, `tests`, `tools` and `compatibility` into a
new source directory, then overlay `inputs/` at that directory's root. The
overlay restores pristine fixture sources before rerunning derivation.
Supply separately qualified compiler and QEMU paths and use a fresh output
directory. The package records the original qualified compiler/tool identities;
it does not package or redefine their qualification contracts.

Only bounded dense-file seeks through the actual native router are credited.
The presence of the new flags provider does not count as execution of its new
commands in this guest. No complete Linux gate or syscall obligation is closed.
