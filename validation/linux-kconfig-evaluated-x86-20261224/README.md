# Linux evaluated Kconfig x86 checkpoint

The fixed Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and
root tree `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77` were restored on an
independent x86-64 Linux host. All 1,942 physical Kconfig candidates and 4,453
materialized tracked leaves were verified by exact Git blob identity. The
pinned upstream Kbuild compiled the real `scripts/kconfig/conf` using GNU
Make, GCC 14.2.0, Bison 3.8.2, Flex 2.6.4 and M4 1.4.19. Build tools from the
Debian snapshot and Python pytest runner versions are recorded in `summary.json`.

| Kbuild ARCH | Original profile | Serialized symbols | Active assignments | Explicit unset | `y` | `m` | Parsed Kconfig include files |
|---|---|---:|---:|---:|---:|---:|---:|
| x86_64 | defconfig | 4,430 | 1,771 | 2,659 | 1,643 | 15 | 1,715 |
| x86_64 | allnoconfig | 996 | 583 | 413 | 524 | 0 | 1,715 |
| x86_64 | allmodconfig | 16,301 | 16,157 | 144 | 5,024 | 10,841 | 1,715 |
| i386 | defconfig | 4,244 | 1,617 | 2,627 | 1,493 | 15 | 1,715 |
| i386 | allnoconfig | 933 | 503 | 430 | 444 | 0 | 1,715 |
| i386 | allmodconfig | 15,921 | 15,762 | 159 | 4,737 | 10,740 | 1,715 |

Every profile had a separately built cold `olddefconfig`/`syncconfig`
reproduction, with byte-identical raw `.config`, `auto.conf`, and
`auto.conf.cmd`. Each of the two finalized ARCH lanes collected and passed all
21 actual upstream `testconfig` cases. The nine new unit tests and nineteen
unchanged lexical Kconfig tests passed; four actual CLI refusal controls
(wrong source pin, changed tracked Kconfig, unsupported ARCH, missing tool)
produced no result report. A prior complete six-profile run also matched all
five raw/map/dependency digests for every profile in the finalized independent
lanes.

The 79-member `evidence.tar.xz` contains exact initial and cold `.config`
and `auto.conf` bytes, exact symbol/dependency maps and source-identity
manifest, both original gate reports, CLI refusal control summary and
path-normalized logs. Generated `auto.conf.cmd` has one explicit absolute
`srctree` guard; the public derivative replaces only that path with
`<LINUX>` and is labeled `.normalized`. Original raw `auto.conf.cmd` equality
and its raw hashes are recorded in the reports; the exact parsed dependency
rows are retained. Raw local build stdout/stderr hashes are likewise preserved
in the reports, while the published logs normalize source/output/workspace
paths. Offline `replay.py` confirms the archive path/digest manifest, six saved
profiles, original raw `.config` and `auto.conf`, normalized dep-file equality,
resolved map and dependency identity bindings. It does not re-create the
private raw path or claim a fresh upstream execution.

```sh
python3 validation/linux-kconfig-evaluated-x86-20261224/replay.py
```

For a real rerun, use `docs/linux-kconfig-evaluated-x86.md`. The scope is one
architecture directory and two Kbuild ARCH aliases, not all 21 physical
architecture directories. This records original Linux configuration behavior,
not HIA kernel implementation, driver connectivity, object activation, a
kernel build or a boot. `inventory_complete` and `full_rewrite_complete` remain
false; no existing lexical or kernel-compatibility obligation is promoted.
