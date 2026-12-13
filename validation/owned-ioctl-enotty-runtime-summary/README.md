# Reconstructed owned ioctl ENOTTY qualification

The native HIA ioctl caller returns full-width `-ENOTTY` (`-25`) for the
retained FIONREAD provider's private unsupported-command sentinel. After the
execution environment reset, this change was reconstructed and freshly passed
**963 native caller executions, 16 PC/Q35 boots and 520 completed guest syscall
returns**. Full Linux replacement remains **HOLD**.

## Exact candidate and behavior

The source predecessor is `de10e4777ae369c12c3651127e148c9e271e72a4`. The fresh
2,384,800-byte, 79-object image has SHA256
`82857970054e71b947c41240c34fb5e0bcc344e01598ad768abf66e00fc08f0f`.
Its generated HIA is byte-identical to the earlier reconstructed target,
SHA256 `e3a98f30d07a49097bc66a63c8b29e4139b8d5eacb27bc5d352a58f8e6552e33`.
The new runtime image also matches the earlier image, but all qualification
reported here comes from fresh executions and new source/report inventories.

Only raw `u32(-95)` from this retained ioctl owner maps to `u32(-25)`, after
restoring the original private syscall number and pointer and before full-width
sign extension. The provider body/object and independent raw `remaining()`
oracle retain their `-95` result. Other owner errors and every RWF path stay
unchanged. Invalid/closed descriptors precede unknown-command or pointer
handling. Unsupported commands call neither the output planner nor terminal.
Known FIONREAD still admits a complete four-byte output before any user write.

The pinned Linux `fs/ioctl.c` source is retained under
`tests/linux_reference/fionread_locked`, at commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, blob
`1c152c2b1b67deb7c156ce513dea072aaa0ebdea`. Linux maps its own ENOIOCTLCMD
sentinel to ENOTTY; this is not a general EOPNOTSUPP translation. Other Linux
ioctls remain unimplemented in this bounded runtime.

## Fresh executed gates

| Gate | Native caller executions | PC/Q35 boots | Completed guest returns |
| --- | ---: | ---: | ---: |
| Focused retained-owner/caller | 381 | 0 | 0 |
| Retained generic caller | 582 | 0 | 0 |
| Focused ioctl/FIONREAD | 0 | 8 | 274 |
| Retained RWF positional vectors | 0 | 8 | 246 |
| Total | 963 | 16 | 520 |

The focused native gate executes 361 real retained-owner paths and observes 48
full-width ENOTTY returns. It compares 48,463,200 complete root/output bytes.
Nine independent high-bit fd/command/number controls keep the other two fields
low. The generic caller gate executes the compiled HIA caller with controlled
imports, rather than real VFS provider calls.

The focused guest gate observes 176 ioctl calls: 52 ENOTTY and 60 EFAULT
returns, with 176 owned output bytes copied. Its complete return-register
comparison covers 43,840 bytes. It includes writable, null, protected,
noncanonical and high-bit pointers, selected low32 commands, descriptor
precedence, complete/noncontiguous output and no partial writes on EFAULT.
The RWF gate observes 64 preadv2 and 48 pwritev2 calls and preserves ten actual
`-95` results. Both groups use one frozen image and read-only external
observation; the observer supplies no results or memory writes to the kernel.

| Accepted fresh report | SHA256 |
| --- | --- |
| `focused-native-r1` | `e6db6c1926ed4a70137481f00c892acce81c253b4dd1ef4505cfe27c085c5aee` |
| `retained-caller-r1` | `6ce9af3dddb1aaaee4fc832cbca9f74a1d4403afce8ced370f4b5f9b642a1e81` |
| `focused-guest-r1` | `1ee664ea93849f9e399562f32f4ace799b135bcdfccb45f032bb08c28c0a9f84` |
| `retained-piov2-guest-r1` | `837d8b8fdc3d90e8f21fc56a3b3f20d73e2657baf1bd88f769bdfab39605b0d7` |

The reconstructed guest workloads have 35/35/40/27 calls per board. The lost
earlier workloads had 35/34/39/29. The aggregate totals coincide, but these
are new controls and reports; the earlier execution counts are not reused.

All 79 complete native objects were reread against ELF79. Only usercopy-frame
changes; **78 objects / 2,173,848 bytes remain identical**. The changed object
is 117,144 bytes, SHA256
`1e2cde293b404f8d9034786fc30ee28fc3825236224305804b00580fde5b2fdc`.
The exact-image boot-stack proof passes with maximum path 20,032 bytes,
required budget 64,192 bytes and configured stack 65,536 bytes. The proof's
unused stack measure is 45,504 bytes. The immutable build report remains
`BUILT`/`runtime_qualified=false`; separate executed reports carry bounded
runtime qualifications.

## Repaired entry points are part of the tested source

Make and the CI provider invocation resolve authoritative runtime JSON roles
when the recipe runs. The lookup subprocess exits before the host test starts;
there is no parse-time lookup or literal dependency on coordinator directory
nesting. The three roles are `native.usercopy_frame_report`,
`native.usercopy_providers_report`, and
`native.usercopy_providers.fionread_report`.

The Make fix was present before this fresh build froze its input inventory.
**All 359 published runtime inputs match the freshly tested candidate.**
There is no post-qualification Make exception. The workflow is outside the
359-input runtime inventory. A dry run without any runtime report, actual
dependency-then-resolution probe, fresh focused Make target, workflow shell
syntax and actual provider-report path/size/hash resolution all passed.
[entrypoint-provenance.json](entrypoint-provenance.json) records these checks.

## Review, preservation and remaining limits

Independent source/native review reread 216 source snapshots and all 381 trace
rows. It confirmed 48 ENOTTY, 80 EBADF, 14 internal EIO results, separate raw
owner/outer results and all nine independent high-bit controls. It adds zero
executions. Full raw host root replay is not claimed because the trace records
their hashes. Independent raw guest readback was pending when this summary
was prepared; the guest execution/observer reports themselves are complete.

Initial reconstruction attempts stopped before native compilation because a
small pinned Linux reference directory was omitted, restoring it encountered
ENOSPC, and the next direct invocation reused a failed output directory. These
receive zero compile or guest credit. Eight reference inputs were restored
against the predecessor inventory, and the accepted build used a fresh cache
directory. Failed diagnostics remain separate from the accepted reports.

Complete frozen source, native runtime and all four accepted suite outputs
were archived with every original and payload reread for size, mode and
SHA256. Full evidence is preserved separately/privately; no objects, dumps or
full traces are published in this compact summary. Native runtime paths remain
intact. [summary.json](summary.json) records report, image, archive, review and
resource-measurement identities.

The earlier [78-object FIONREAD campaign](../owned-fionread-runtime-summary/README.md)
is historical. This work does not establish general ioctl compatibility,
scheduling, SMP, general supervisor fault recovery or full Linux replacement.
Canonical state is compared at final observation; complete independent
per-syscall kernel-state snapshots are not claimed.
