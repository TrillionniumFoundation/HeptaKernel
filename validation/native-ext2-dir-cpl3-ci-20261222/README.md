# Independent CPL3 CI validation

This record covers the new, separate `native-ext2-dir-cpl3.yml` workflow. The hosted job has not run. No HIA compilation, privileged kernel subject call, or guest execution was added by these CI checks.

The final local control job `1a29f461f94-d253-c68b` exited 0: seven source/interface controls, eleven real small-file/negative controls, and complete rereads of 340 declared inputs. All 335 pre-existing inputs match Git commit `90c49aa8d310107f5d04518dece0654992c5cbd2` byte for byte. The other five inputs are the new workflow, helper, tests, documentation, and complete pinned original workflow fixture.

The actual QEMU restoration job `1a29f42fb3d-d253-c63b` exited 0. It ran the original complete capsule verification program with only its output prefix changed: all 1,503 base payload members were checked, exactly 171 runtime files restored, and the version/PC-paused/Q35-paused probes completed. No guest kernel was run.

Earlier unsuccessful attempts remain in the archive. The first partial private source copy lacked the original Core bootstrap. A first source-test run hit the host's default temporary-directory quota and lacked two declared overlay files. The first timeout control expected GNU's 124; the actual AI395 `timeout (uutils coreutils) 0.10.0` returned 137 after the one-second budget. Its original command status remains FAIL. Final controls record the executable implementation and expect its observed negative result; neither result is reported as a successful compiler or guest command. Final tests use a new private mode-0700 temporary directory.

## Archive and existing byte dependencies

`raw-evidence.tar.xz` contains all new source, command, stream and review records: 642 members and 8,179,024 payload bytes. Its full manifest is the first member. Every new regular file's complete bytes and mode were independently read back. Two intentionally unsafe/safe symlinks from the archive controls are retained as exact literal link descriptors, not active archive symlinks; their targets were never read.

The manifest explicitly binds 174 unchanged files to already-published original bytes: three archive parts and the 171 restored QEMU files. The original capsule is under `validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2/`, with full archive SHA256 `5cb1129133fba5adec971ff8be7b83071876aec6996eeed768d42c5da793280e` and manifest SHA256 `8e8b36d58258bc764c558de9c348e00f12d442fec3e3cc71a959c36a07bf4deb`. Each dependency is completely reread and mapped to its immutable Git blob or exact tar member; no newly generated command stream or source is externalized. Reading this package together with that existing capsule reconstructs the complete observation inputs. The future hosted workflow's own artifact contains its complete live output, without this storage deduplication.

The workflow plans seven original compiler bootstraps, ten preparation compilations, twenty-four graph compilations, sixteen actual CPL3 guests and saved verification. Previous local native and guest counts are not reused as results of the new hosted workflow. Default runtime adoption and the new 64 MiB snapshot/lease profile remain separate work.
