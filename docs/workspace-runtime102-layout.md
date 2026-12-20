# Workspace source compatibility through runtime102

The workspace mapping contract keeps the original runtime97 boot identity and
its complete ABI bytes. The versioned binder retains the original runtime97
v1 and runtime99 v2 outputs and adds a distinct runtime100 v3 result. Runtime100
is admitted only by its complete 25,494-byte source identity, Git blob
`c16fba544f96e3ebaa54f2790c208cb6b5ab2669`; an unlisted source remains refused.
This supersedes the runtime100 branch's earlier replacement of the historical
v1 pin. Historical source and execution records retain their original scope.

The default `arch/x86_64/disk_init_boot.S` remains runtime100. The selected
runtime102 image uses `arch/x86_64/disk_init_timer_activate_boot.S`. A proof of
the default source alone cannot establish the selected source's layout.

## Four-object composition

`tools/check_workspace_runtime102_layout.py` builds four real ELF64 relocatable
objects and reuses the existing complete comparers:

| Transition | Exact retained obligation |
| --- | --- |
| Legacy workspace fixture to default runtime100 | Original two-substitution source projection; full data, relocations, absolute symbols, data/BSS symbols and four stack boundaries; original six source and five object controls |
| Default runtime100 to import-start runtime101 | Exact reversible source derivation; only the canonical 107-byte request copy may replace existing zero padding at `.data[624:731]`; all 133 original storage symbols and 17 data/275 readonly relocations remain checked |
| Runtime101 to selected timer runtime102 | Exact reversible timer call-site replacement; complete writable, readonly, BSS and Multiboot storage shapes, contents and symbols remain unchanged |

The import-start transition preserves its original 39 malformed-object
controls. Three additional selected-object controls reject changed copied
request bytes, changed bytes outside the copy and changed canonical readonly
request bytes. Every control operates on object bytes without executing them.

The composed report explicitly records that complete `.data` equality across
all four objects is false: runtime101 installs the canonical request in the
existing padding. The permitted range, exact request, unchanged bytes outside
that range, storage relocations and retained old symbols are bound by the
original import-start checker. The runtime102 comparison then preserves that
entire runtime101 storage image.

Thirteen original mapping projection/object-check functions are retained
verbatim. The checker replays the original v2 binder against the same
historical runtime97 and runtime99 roots and requires equality of every result
field, including their original schemas. Four complete-source identity
controls exercise the new runtime100 admission. Historical replay invokes no
assembler and adds no native execution.

## Run and saved replay

Both fixed historical commits must be available for the original-source
replay: `4b0d21bc08573d33da49227ba59acefed6219027` and
`63a0859c37fa9f463363284a5dfbea86e35cdbe0`. The tracked checkout must be clean.
Use a fresh output path for the first command:

```sh
python3 -I -S -B tools/check_workspace_runtime102_layout.py \
  --output build/workspace-runtime102-layout
python3 -I -S -B tools/check_workspace_runtime102_layout.py \
  --output build/workspace-runtime102-layout --verify-saved
```

The first command performs four host assembler invocations. The second
independently rechecks the complete saved source inputs, historical bindings,
object bytes, original controls and all three transitions with zero new
assembler invocations. Both commands retain complete reports, exact command
receipts and their output. The standalone workflow executes these commands
without changing a native compiler, object pin or capacity policy.

This is relative object-layout compatibility. A new source result does not
qualify the owner-v2 native graph at that source, the mapping runtime, physical
ownership, exclusive workspace leases, live retirement or activation. Final
linked placement, resident fit, complete-image stack bounds and actual guest
execution require the independent runtime102 build and guest campaigns.
`runtime_qualified` remains false and full Linux acceptance remains `HOLD`.
