# Native HIA VFS user-copy coordinator

Admission, raw copying, copied-prefix publication and commit now execute in native HIA. This separately qualified CPL0 component retains exclusive resident roots and the existing two-page user window.

| Check | Observed result |
| --- | --- |
| Cases / PC-Q35 executions | 26 / 52 PASS |
| Native coordinator calls | 52 |
| Recovered supervisor faults | 22 |
| Complete roots compared per run | 21,448 bytes |
| Ordinary / separately qualified privileged objects | 6 / 2 |
| Coordinator external call relocations | 6 |
| Compiler generations | Four identical native executables |
| Empty-PATH successor rebuilds | 3 |
| Compiler refusals / unchanged providers | 29 / 6 |
| Guest source / tool / artifact identities reread | 174 / 14 / 1,703 |
| Whole-system gates / complete syscalls closed | 0 / 0 |
| Full Linux acceptance | HOLD |

The fixture installs the unchanged native PF entry and calls one native coordinator. Bootstrap and observation remain non-HIA; assembly no longer sequences admission/copy/commit.

The distinct privileged-view profile retains effect16 and the exact frozen raw-copy import with effects30. Its `.hia.kabi` contract is separate from ordinary `.hia.abi`. The ordinary gate admits six providers and refuses both privileged objects. A separate fixed-graph observer binds all eight sealed objects, signatures, bytes and declared relocations; it is not a general native privileged linker.

The archive retains complete `compiler/` and `guest/` originals. Its 1,908 files were independently reread against `artifact-manifest.json`. `summary.json` binds scope, source, tools, compiler and results.

Archive size: 970,136 bytes. SHA-256: `a167624c946a9acdea1954d8bbc29e860e13ab5baf5cc25d9751f380cfe1c988`.

See [contract and reproduction](../../docs/native-vfs-usercopy-coordinator.md). Real SYSCALL entry/exit, task-owned memory, concurrency and full Linux behavior remain open. Remote CI had not run when this capsule was created.
