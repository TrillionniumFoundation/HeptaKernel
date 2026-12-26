# Further genuine Linux Kconfig targets and generated defconfigs

The original pin and lexical scope remain unchanged. The cross evaluation
runner now additionally accepts:

| ARCH | Genuine target GCC | Official original default target |
|---|---|---|
| powerpc | `powerpc64le-linux-gnu-gcc` | `ppc64le_defconfig` |
| s390 | `s390x-linux-gnu-gcc` | `defconfig` |
| mips | `mips64el-linux-gnuabi64-gcc` | `32r2el_defconfig` |
| loongarch | `loongarch64-linux-gnu-gcc` | `loongson64_defconfig` |

Restore the pinned Linux checkout and original cross toolchains as in
`linux-kconfig-evaluated-cross.md`; additionally materialize all tracked files
under the four selected architectures (the original source and its graft-free
root tree are verified, not replaced):

```sh
git -C linux-pinned sparse-checkout add '/arch/powerpc/' '/arch/s390/' \
  '/arch/mips/' '/arch/loongarch/'
```

Use the same real target compiler library/host tool inputs and command, with
`--arch powerpc`, `--arch s390`, `--arch mips`, or `--arch loongarch`. The
runner allows original Kbuild to derive cross tool variables for these later
architectures (e.g. PowerPC can add `--synthetic` to NM). The earlier ARM and
RISC-V entrypoint branches remain as previously qualified.

The fixed Linux Makefiles choose **generated** default targets for PowerPC
and MIPS. PowerPC merges the pinned `ppc64_defconfig` and `le.config` through
original `scripts/Makefile.defconf`. MIPS invokes the pinned `generic_defconfig`,
`generic/32r2.config` and `generic/el.config` then the original
`generic-board-config.sh` and `olddefconfig` path. There is no corresponding
physical `configs/ppc64le_defconfig` or `configs/32r2el_defconfig` file. The
runner requires the exact original required base/fragments and records each
actually observed `Using ... as base` / `Merging ...` original source path
and Git blob from the verbose nested Kbuild target. Missing or changed
fragments and external merge inputs refuse qualification. The initial
incorrect gate admissions and quiet-vs-verbose marker refusal are preserved
in the evidence; the latter original generated configs actually succeeded.

Target width/endian is taken from the actual resolved Kconfig values, not
inferred from the GCC executable name. A single genuine PowerPC64LE compiler
can qualify a real PowerPC32 BE configuration via an explicit ELF20 probe, and
MIPS64EL can qualify an actual MIPS32 LE or BE result. Each profile uses the
corresponding width/endian compiler and relocatable linker probe. Unsupported
modes refuse rather than borrowing host GCC. All qualified outputs retain
fresh independent cold raw config/auto.conf/dependency equality and original
21-case Linux `testconfig` pass. Results are not Linux kernel implementation,
whole-architecture coverage, or a kernel build/boot.
