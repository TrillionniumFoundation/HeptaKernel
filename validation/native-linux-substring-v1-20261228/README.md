# Native substring selected evidence

The selected run3 executes 39,338 ordinary HIA calls, 653 protected-memory calls,
23,599 exact pinned Linux C comparisons and four separately attributed compiled
incorrect implementations. Complete saved replay and seventeen refusal/control
tests pass. Original raw journals, build products, source dependencies, Core and
Disjoint compiler profiles and direct compiler/ELF tools are retained.

The archive also retains the initial duplicate-SSA compilation failure and the
separate run2 execution. Run2's original observer is retained as
`runner.original.py`; its report still names the original execution path. Only
run3 supplies the selected counts. Replaying a historical attempt requires its
original source version and original paths in an isolated environment.

`manifest.json` records every member's absolute original path, bytes, mode and
SHA-256. Check all archive members without execution:

```sh
python3 -I -S -B validation/native-linux-substring-v1-20261228/verify_capsule.py
```

For semantic replay, restore original paths in an isolated environment and use
the selected reader's `--verify-only` entry. The archive has external operating
system, Python runtime, C headers and shared-library dependencies. It is not a
standalone virtual machine. Fresh-path rebuild commands are in
`docs/native-linux-substring-v1.md`.

Guest executions are zero. Default caller integration and full Linux acceptance
retain separate requirements.
