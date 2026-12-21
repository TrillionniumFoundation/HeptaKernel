# Workspace builder source-basis separation

The workspace RAM derivation names a historical disk-memory builder. A later
disk-memory change added the getcwd frame composition without changing the
526-byte `adapted_source` function copied by this component. That historical
whole-file identity must not be treated as the identity of the current live
builder.

`tests/default_task_workspace_builder_basis.py` binds two distinct sources:

| Role | Exact source |
| --- | --- |
| Historical disk-memory derivation data | `tests/fixtures/disk_init_memory_builder_4b322c08.py.txt`, original Git blob `4b322c08a730072ba81222060b28b2515a7eab1d` |
| Historical workspace-RAM derivation data used by mapping | `tests/fixtures/workspace_memory_builder_f7825f24.py.txt`, original Git blob `f7825f24f78c49a2a6a1af2acde5904daab17159` |
| Current executable builders | The normal files under `tests/`, separately pinned by full byte count, SHA-256 and Git blob identity |

The two fixtures are read as data and never imported or executed. Their exact
paths and complete contents are checked before they satisfy a historical
`source_basis` row. An identical file at a different path cannot substitute for
either fixture. The old ABI source-basis rows, original mapping-builder
identity constants and retirement locks retain their original values.

The live disk-memory module and the live workspace-RAM module are still
imported from their original paths. Both complete files must match the current
pins before the binding is accepted. The four historical/current copies of
`adapted_source` must all equal the original 526-byte function. The original
RAM algorithms and the mapping component's existing copied-function checks
remain unchanged. Complete source snapshots include the helper, current
builders and both data fixtures; saved native reports reread those inputs.

The regression entry point is:

```sh
python3 -I -S -B tests/test_default_task_workspace_builder_basis.py
```

It exercises the RAM, mapping and active retirement-v2 source bindings,
checks all unchanged original RAM function bodies, and rejects whole-file
drift, historical/current substitution, wrong live paths, changed basis
identities, changed historical references, fixture-path substitution,
symlinks and optimized Python execution. It does not call a native subject,
compiler or guest. Native compilation and behavior qualification remain
separate fresh workflow requirements; this source-basis check carries no
historical execution credit forward.

The separate `native-workspace-builder-source-basis.yml` workflow runs this
regression on main. The original workspace compile/behavior workflows and
their exact main-workflow derivation pins remain unchanged.
