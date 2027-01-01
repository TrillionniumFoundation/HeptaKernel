# Ordinary cold brk metadata: complete native qualification

The new HIA producer fills the missing accepted-load-range, byte-ceiling and
protected-policy fields before prepared shared-VM initialization. Its native
composition imports the original, separately qualified policy implementation.
The source and contract are described in
[the component document](../../docs/native-disk-init-brk-boot-prepare-v1.md).

## Current revision: r2

Revision r2 adds an explicit `-O` / `-OO` refusal at the source author's entry.
Both optimized `--write` attempts were rejected before any generated artifact's
bytes, mode or modification time changed. The HIA bytes are unchanged. All
source, object-build, host-call and saved-replay gates were independently rerun
in fresh r2 output directories after the Python author changed. The complete
r1 observations remain in their original archived form in `r1/`.

| Gate | Actual r2 result |
| --- | --- |
| Source execution | 264 complete-root cases and four full-u64 private-result probes |
| Source author optimization | Two rejected optimized write attempts, no artifact changes |
| Native object compilation | Seven two-object graphs, 28 actual compiler invocations |
| Native prelink | Each graph: two objects, three ABI records, one external call relocation |
| Stack policy | Maximum 47,104 / 65,536 bytes, including complete ordinary transitive calls |
| Native observations | 821 attempted calls, 821 known returns, 821 complete observations |
| Correct implementation | 815 calls, including six protected-buffer or NULL-pointer cases |
| Incorrect native controls | Five detected: file/memory size confusion, wrong heap ceiling, incomplete cold-owner check, skipped final configuration word, truncated private result |
| Full-width native propagation | One real provider result equal to `2^32`, preserved with both full roots unchanged |
| Saved replay | Complete ordered inventory and all full before/after roots accepted; zero new target calls |
| Guest / physical backend calls | Zero / zero |

The compiler, prelink, complete text binding, loaded RX segment binding and
stack gates ran unchanged. The native provider and adapter are actual
compiler-produced HIA objects. Python supplies host allocations, stimuli and
independent expected byte-level results.

## Contents of each revision

- `summary.json`: compact actual totals and retained scope.
- `build-report.json`: original compiler-produced object, native-link, text and stack observations.
- `host-report.json`: original complete-root native observations and call accounting.
- `source-model.json`: separate source-interpreter observations.
- `evidence.tar.xz`: complete original build, host observations, call journal,
  selected qualified toolchain restoration and source-model output.
- `manifest.json`: each archive member's original absolute path, byte count,
  mode and SHA-256, plus complete archive readback results.

Revision r2 additionally retains `optimization-controls.json`. Inside each
archive, `build/inputs/` retains the complete selected source and Python-import
closure. `host/roots/` retains every distinct complete observed root. The journal
records attempt, return and observation separately for each actual call.
`toolchains/` preserves the complete selected Core, Views and Disjoint restoration.

Archive member names are relative. The manifest preserves the actual original
paths, and the existing saved validators require those exact source/profile
identities. Archive relocation alone is not a new validation result and does
not authorize rewriting historical absolute-path fields. R1 verification uses
its own archived source inputs, including its original Python author; current
source verification is established by r2.

## Scope retained

The ordinary producer verifies the complete configuration and cold-owner
ranges, initializes policy from the supplied immutable ELF, and publishes only
the 40-byte load-range/ceiling region and 128-byte policy. It leaves canonical
brk state, PMM ownership, pool, claim, configuration and all other bytes intact.

The final cold caller still has to prove that this supplied ELF is the actual
accepted image and that the system view is the actual protected owner. This
campaign does not execute the prepared shared coordinator, install syscall 12,
change active mappings, allocate or zero physical memory, or adopt a new
default runtime. Full Linux acceptance remains **HOLD**.
