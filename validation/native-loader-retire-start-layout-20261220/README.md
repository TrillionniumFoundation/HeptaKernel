# Explicit runtime103 retirement layout: actual assembled checks

Clean source commit `1e50485dc1134f705e7ebb6ceeb1e721e4a36cb9` extends published
`4cf04f596d7dd9a2c4aeb081daa04c45982509f7` with five new files.
The single exact assembly substitution preserves every other source byte.
The new boot source SHA-256 is
`24c33c3cf08c73f1df4c633c29ba43f3f7829f7b35c003aadae51b6b99d38fb8`.

The actual clean-commit command returned 0 in 2.218 seconds.
Both before/after source checks were clean. Four assembly fixture compilations
and four linked ELF images validated all 29 call sites, 26 unchanged boundary
binders, the explicit retirement and pages-alias successor bindings, all original
storage symbols, and 31 refusal controls. All 31 controls were rejected.

The pages-alias successor retains every original check. Its only three source
substitutions qualify the original pages/paging functions and route retirement
to the explicit four-scalar runtime103 binder. Source recovery is byte exact.
An earlier probe exposed this old three-call dependency; the historical binder
remains unchanged and is explicitly required to reject the runtime103 image.

The existing 16-byte observation and 64-byte retirement receipt remain in their
original BSS roots. Actual ELF load, alignment, disjointness, copy-window, code,
immutable-root and four-stack exclusions are checked. Writable addresses and
relative read-only layout are compared to an independently assembled runtime102.

The stubs were never executed. This is source and actual ELF layout evidence,
with zero HIA compilations, native entries or guest executions. Complete native
object binding and all four full-runtime stack proofs are separate pending
requirements. Runtime103 and whole-Linux qualification remain **HOLD**.
The default and explicit runtime102 sources are unchanged.

The archive contains 66 complete files (4749478
uncompressed bytes). Every retained member was reread and compared with the
original. `manifest.json` gives all identities and actual command/source data.

`source-and-evidence.bundle` retains the exact source and evidence commits above.
Its only prerequisite is public commit `4cf04f596d7dd9a2c4aeb081daa04c45982509f7`.
`source-bundle.json` records the complete transfer identity. From a checkout
containing that prerequisite, verify and import the bundle before creating a
separate worktree at the recorded source commit:

```sh
git bundle verify validation/native-loader-retire-start-layout-20261220/source-and-evidence.bundle
git fetch validation/native-loader-retire-start-layout-20261220/source-and-evidence.bundle HEAD
git worktree add --detach ../runtime103-layout-source 1e50485dc1134f705e7ebb6ceeb1e721e4a36cb9
```

In that isolated worktree, run the exact Python command recorded in the manifest,
using a new output directory. The reproduced result remains an unexecuted ELF
layout check and provides no native-entry or guest-execution credit.
