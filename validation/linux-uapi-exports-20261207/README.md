# Actual pinned Linux headers_install export inventory

**4 of 21 fixed architecture labels** currently pass actual host
exports and separate clean replays. Every label remains explicit in
[matrix.json](matrix.json); unrun or failed labels do not receive pass credit.

| ARCH | Status | Installed headers | Installed bytes | Generated inputs |
| --- | --- | ---: | ---: | ---: |
| alpha | NOT_RUN_YET | — | — | — |
| arc | NOT_RUN_YET | — | — | — |
| [arm](arm/report.json) | PASS | 993 | 7,229,223 | 20 |
| [arm64](arm64-symlink-inputs/report.json) | PASS | 996 | 7,281,984 | 20 |
| csky | NOT_RUN_YET | — | — | — |
| hexagon | NOT_RUN_YET | — | — | — |
| loongarch | NOT_RUN_YET | — | — | — |
| m68k | NOT_RUN_YET | — | — | — |
| microblaze | NOT_RUN_YET | — | — | — |
| mips | NOT_RUN_YET | — | — | — |
| nios2 | NOT_RUN_YET | — | — | — |
| openrisc | NOT_RUN_YET | — | — | — |
| parisc | NOT_RUN_YET | — | — | — |
| powerpc | NOT_RUN_YET | — | — | — |
| [riscv](riscv/report.json) | PASS | 999 | 7,266,655 | 26 |
| s390 | NOT_RUN_YET | — | — | — |
| sh | NOT_RUN_YET | — | — | — |
| sparc | NOT_RUN_YET | — | — | — |
| um | NOT_RUN_YET | — | — | — |
| [x86](x86/report.json) | PASS | 1,025 | 7,411,119 | 18 |
| xtensa | NOT_RUN_YET | — | — | — |

Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and root tree
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77` remain fixed. Each member uses
separate primary/replay build and install roots. Actual argv, exit codes, output
paths, byte counts, SHA-256 values, original sanitizer inputs, and generated
input provenance are retained. Only host build tools and header generators run.

The first arm64 attempt exposed an omitted pinned syscall-table symlink. Its
[failed command and source explanation](arm64/source-analysis.md) remain intact.
The corrected 2,780-entry source slice adds exactly two fixed table paths and
changes none of the prior 2,778 input identities. The validator permits only
pinned relative links directly to selected regular files, recording both link
and resolved target blob identities. Each later input correction, if needed,
must retain the failing attempt and a separate exact source delta.

Complete original bytes are preserved by [lossless capsules](capsule-storage/README.md).
Each capsule reconstructs the exact original tar stream and compressed archive
against fixed-hash bases. Sources, raw make output, generated and installed
headers, host binaries, command metadata, tests and producer code remain
recoverable. Published originals are not rerun or counted again after recovery.

The exporter has 14 host tests covering immutable sources, exact install/replay
sets, saved command parsing, generated provenance, and restricted symlinks.
The capsule has 10 host tests for exact reconstruction and corrupt/missing
references. Executed test sources and raw results are archived.

The qualified tracked-tree and path-candidate inventory is unchanged. This
matrix describes source header exports for the recorded ARCH/host make target.
It does not resolve structure layout, ioctl/compat ABI semantics, every build
configuration, driver IDs, target execution, or complete Linux behavior. Both
global completion flags remain false and no full acceptance gate closes.
