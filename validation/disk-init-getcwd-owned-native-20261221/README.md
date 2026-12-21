# Owned-getcwd actual native compiler checkpoint

The additive `native_disk_init_getcwd_owned_frame` candidate is now compiled
by the existing qualified User-view native compiler, twice, with identical
outputs. This is actual compiler execution, distinct from the mocked compiler
processes in the 34-test build/readback suite.

| Observation | Result |
| --- | --- |
| Compiler invocations | 2, both exit 0 |
| Captured compiler qualification files | 527 |
| Bound candidate source inputs | 92 |
| Emitted object bytes | 131,928 |
| ABI records | 20: one export, 19 imports |
| External rel32 relocations | 37 |
| Candidate invocations | 0 |
| Privileged calls / guest executions | 0 / 0 |

Both compiler stdout streams and the final object have SHA-256
`96e070400e34aee220d316183e8b1b95302361a19ac9b5abbe1e2832e77d0cf1`.
The source is pinned to
`f4d2179c48e6befbff4e7e921df829045b60e605c00fb7ce4af3ebd13cfc739e`;
its ABI is
`be17a796254ae666630dafe9fceea4bc84e23289b73fe30ee0a13880d245a016`.

The original compile report, saved-report readback command and guarded readback
are preserved byte-for-byte here. The complete original report, all source
snapshots, compiler stages, objects and logs remain in the archive. Guarded
readback verifies the original compiler and candidate closure with zero
compiler, subprocess, process-escape or native-load attempts.

## Durable archive

- [heptakernel-owned-getcwd-native-recovery-1baf-r1.tar.gz](https://chatgpt.com/library?file_id=libfile_fde3_f-60d0086416788191a6bdf1a3fc3c8fc5_8da960a3c0b48191a74898256d846263&account_id=personal)
- [heptakernel-owned-getcwd-native-recovery-1baf-r1.archive-receipt.json](https://chatgpt.com/library?file_id=libfile_fde3_f-f87c9ae11cdc8191bf2741e2df262290_8da960a3c0b48191a74898256d846263&account_id=personal)

The 3,512,909-byte archive has SHA-256
`12eeaef4e1409de463b194a5819aa8108ac86074b82427fd3a702c2d7fde7d5f`.
All 635 members were verified before upload. Recovery rechecks the archive's
complete bytes, preserves historical path identities and extracts only the
selected original records; it does not rerun the compiler or claim the deleted
ephemeral paths still exist. Library access is owner-scoped.

## Next acceptance boundary

The [provider-binding reader](../disk-init-getcwd-owned-provider-binding-20261221/README.md)
checks complete existing provider evidence before structural composition.
Current-source provider qualification, mixed privileged admission, actual
owned-copy execution, stack/entry integration and guest syscall 79 still need
their own evidence. This checkpoint is `COMPILED`, not runtime-qualified.
The default image is unchanged and full Linux acceptance remains **HOLD**.
