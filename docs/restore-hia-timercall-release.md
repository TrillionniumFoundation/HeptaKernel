# Restore the released timercall producer

The complete timercall release is retained in
`validation/native-hia-timercall-20261218`. A fresh host can recover that exact
producer without rebuilding the compiler or depending on the original build
directory. From the repository root, with assertions enabled:

```sh
python3 -I -S -B tools/restore_hia_timercall_release.py \
  --output build/restored-timercall-release
```

The output must be new. Pass its `release` subdirectory to commands which
accept `--timercall-compiler-dir`.

For a sparse checkout, materialize the original archive and member manifest,
or pass their exact copies with `--archive` and `--manifest`. Both inputs have
pinned sizes and SHA-256 identities. The tool checks all 1,554 original archive
members, restores the 776 released files with their original modes, and runs
the unchanged `bootstrap_hia_timercall.validate_compiler` against the current
repository's source and locks. It rereads the source, both input files, and all
restored files before reporting `PASS_RELEASE_RESTORATION`.

The compiler identity remains
`04a20a8b458e8ce7fff5e1b87dc2adc4fd26998c024c3a2d656e6a0b509f4759`.
All 20 preserved profile locks remain subject to the original released
validator. A changed validator input, incomplete archive, or existing output
directory causes failure. Partial output from failed validation is retained
with a failure report and must not be used as a qualified producer.

Restoration executes no archived compiler, native kernel entry, privileged
terminal, or guest. The report records these counts as zero. Runtime102 needs
its own fresh native build, metadata and physical bindings, stack checks, and
guest campaigns using the restored producer.
