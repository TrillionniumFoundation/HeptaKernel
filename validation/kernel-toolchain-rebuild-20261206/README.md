# Reproduced locked kernel compiler

The ordinary kernel-tlb compiler was rebuilt from the exact clean Hepta
commit `565ee9bb13c06e6aaf748611747617379b76c4c2`. The unchanged bootstrap
completed its qualification, native successor generations and empty-PATH
self-rebuilds. The final compiler remains
`b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`.

`originals.tar.xz` preserves all 2,491 original files produced by the
qualification, including source, compiler binaries, reports and controls.
The compressed manifest records each exact size and SHA-256. Extract into
a new compiler directory, then run `validate_compiler` from
`tools/bootstrap_hia_kernel.py` before using it. Restoring these originals
does not count as another bootstrap execution.

For a fresh reproduction, fetch only the locked upstream commit with
`git fetch --depth=1 origin 565ee9bb13c06e6aaf748611747617379b76c4c2`,
check it out cleanly, and run the existing `tools/bootstrap_hia_kernel.py`.
This avoids loading unrelated upstream history into a transient executor.
The separate Core, user-frame and RF-aware compiler locks remain unchanged;
full Linux acceptance remains **HOLD**.
