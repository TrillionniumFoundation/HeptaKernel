# Actual pinned Linux headers_install export inventory

Three of the 21 architecture labels derived from the pinned tree have qualified
actual host exports and separate clean replays. Every remaining label stays
explicitly `NOT_RUN_YET` in [matrix.json](matrix.json).

| ARCH | Installed headers | Installed bytes | Generated inputs | Evidence |
| --- | ---: | ---: | ---: | --- |
| x86 | 1,025 | 7,411,119 | 18 | [Original checkpoint](x86/README.md) |
| arm64 | 996 | 7,281,984 | 20 | [Corrected-slice run](arm64-symlink-inputs/report.json) |
| riscv | 999 | 7,266,655 | 26 | [Actual export and replay](riscv/README.md) |

Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and tree
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77` remain fixed. Each member uses
separate primary/replay build and install roots. The actual commands, output
paths, byte counts, SHA-256 values, original sanitizer inputs, and generated
input provenance are retained. Only host build tools and header generators ran.

The first arm64 attempt exposed a missing source-slice dependency: the tracked
`arch/arm64/tools/syscall_64.tbl` symlink. Its failed make exit and original
outputs remain in [arm64/report.json](arm64/report.json). The corrected slice
adds exactly two fixed table paths, including that literal symlink, and changes
none of the original 2,778 source inputs. The host validator restricts links to
selected regular files and records both the symlink blob and resolved table
blob. The successful arm64 result is 996 installed headers, with 18 generic
wrappers, one syscall header, and one version header. Its only excluded tracked
header in the used roots is recorded in the compressed exclusion manifest.

Complete original bytes are preserved by [lossless capsules](capsule-storage/README.md),
including the failed attempt. A capsule reconstructs the exact original tar
stream and exact original compressed archive using fixed-hash archived bases.
The source snapshot is retained once, with the two additional literal blobs
stored separately. No original bytes are omitted by this storage deduplication.

The 14 exporter tests cover source identity, exact install/replay sets, saved
command parsing, generated provenance, and restricted symlinks; 10 capsule
tests cover exact reconstruction and corrupt/missing references. Raw test
outputs and their executed source versions are archived. The x86 qualification
was not rerun or counted again after environment recovery.

The qualified tracked-tree/path-candidate inventory is unchanged. These are
source header exports, not resolved structure layouts, ioctl/compat ABI
semantics, all configuration variants, driver IDs, or complete Linux behavior.
Both global completion flags remain false; no full acceptance gate closes.
