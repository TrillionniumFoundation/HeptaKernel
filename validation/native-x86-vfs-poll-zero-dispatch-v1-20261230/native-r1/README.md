# poll(2) zero-timeout production integration: first build

The five source and validation files are published with their exact 122-file input closure and real first-build evidence. The shared production router and builder are retained as before/after snapshots only. Production acceptance remains open.

## Observed results

- 122 source files (3,246,539 bytes), 50 qualified assets, and external tool identities were frozen and checked before execution.
- 20 synthetic validation-contract methods passed. These are validation tests, not native syscall calls.
- The first production build completed 59 compiler attempts and 3 native prelinks. It retained 1,002 original output files (29,115,542 bytes).
- The unchanged stack gate then rejected the candidate. Native fixture calls, original C calls, and guest executions are all zero.
- A separate immutable diagnostic decoded the two existing ELF text sections exactly once each. It compiled nothing, loaded no subject library, and called no subject function.

| Export | Candidate body / required bytes | Original body / required bytes |
| --- | ---: | ---: |
| native_linux_vfs_dispatch | 28,840 / 90,640 | 28,568 / 89,824 |
| native_vfs_preadv2_syscalls | 21,944 / 69,952 | 21,944 / 69,952 |
| native_vfs_preadv_syscalls | 20,536 / 65,728 | 20,536 / 65,728 |

The bound uses the original rule, `3 * (body_bytes + 8) + 4096 <= 65536`. Both router versions fail on the existing preadv2/open_owner_rwf path. New poll routing adds 272 body bytes and 816 policy bytes to the router bound. The longest chain does not pass through a poll helper.

The retained boot policy separately declares 262,144-byte syscall and IRQ stacks. This declaration alone does not bind the tested host caller or authorize changing the helper's 65,536-byte gate. The next source audit must establish the actual caller contract or identify a source-level reduction while preserving all original obligations.

## Evidence layout

`source-history/` contains the original and candidate production pair, the exact five added files' source lineage, independent reviews, and complete baseline source blocks. The top-level reports contain the frozen inputs, materialization, preflight, failed build, and static diagnosis. `process/` records this task's own explicit requests, terminal states, stdout and stderr without accessing any runtime-private job directory. Controller sources are retained under `controllers/`.

The earlier subviews-tool recovery receipt is a byte-only restore of already qualified assets; it is not a new compiler qualification. This record neither enables the default runtime nor claims whole Linux completion.
