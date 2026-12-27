# Rebuild the three disk-init base compilers

This functional build starts with two revisions of
[Hepta](https://github.com/TrillionniumFoundation/Hepta), a Linux x86-64
Python 3 installation and GNU ld. It consumes no prebuilt Hepta executable.
Use a new output directory on an executable filesystem. The input paths
can point to full source trees or the exact subsets in
`tools/disk_init_base_sources.json`.

| Option | Hepta commit | Pinned inputs |
| --- | --- | ---: |
| `--core-root` | `f33d8da316de8fdf27b504371f1a5310997ff548` | 71 |
| `--kernel-root` | `565ee9bb13c06e6aaf748611747617379b76c4c2` | 79 |

```sh
out="$PWD/build/base-compilers"
python3 -ISB tools/rebuild_disk_init_base.py \
  --core-root "$HEPTA_CORE" --kernel-root "$HEPTA_KERNEL" --output "$out"
python3 -ISB tests/test_disk_init_base.py --build "$out"
```

The builder copies just the pinned inputs to `$out/sources`, checks nine
project files, and runs the two seed builds in isolated Python processes.
Use `--workers 1` for a serial build. Each B0 shared seed uses GNU ld. Its
successors B1, B2 and B3 must all match the flat image recorded in the
respective toolchain lock. B3 compiles the standalone compiler, which
rebuilds twice with an empty PATH. The new kernel compiler then compiles
the link-disjoint seed. The disjoint compiler recompiles its own candidate
three times with identical output.

| Disk-init argument | Executable relative to `$out` | Bytes |
| --- | --- | ---: |
| `--core-compiler` | `core/native-compiler-rebuilt-2` | 673903 |
| `--kernel-compiler`, `--fault-compiler` | `kernel/compiler-rebuilt-2` | 870835 |
| `--disjoint-compiler`, `--bootstrap-compiler` | `disjoint/compiler-rebuilt-2` | 853923 |

`base-build.json` records the executable paths, byte counts, source and
executable hashes, revisions and input manifest hash. Intermediate receipts
are retained. The test checks the B0 through standalone producer chain,
recompiles all three executables and rebuilds the disjoint seed directly
from the new kernel compiler. An optional `--reference DIR` on the test
compares each result with an existing qualification directory using the
same three relative paths.

The source build leaves the release qualification scripts, acceptance
reports, compiler locks and default kernel configuration unchanged. Its
receipt covers reproduction only. Full Linux acceptance remains **HOLD**.
