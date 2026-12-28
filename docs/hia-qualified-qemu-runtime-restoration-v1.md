# Qualified QEMU runtime restoration

`tools/restore_hia_qualified_qemu_v1.py` restores the existing Debian QEMU
10.0.13 runtime into a fresh directory and verifies an existing restoration
without launching QEMU. Production consumers retain their original emulator
binary and version requirements.

## Pinned input

The restorer reads `manifest.json` and the three
`raw-evidence.tar.xz.part-00`, `part-01` and `part-02` files under
`validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2/`.
They must be materialized in the checkout. The restorer performs no network
operations or package installation.

The concatenated archive contains 24,656,740 bytes with SHA-256
`5cb1129133fba5adec971ff8be7b83071876aec6996eeed768d42c5da793280e`.
Its 525,465-byte external manifest has SHA-256
`8e8b36d58258bc764c558de9c348e00f12d442fec3e3cc71a959c36a07bf4deb`.
The tool also independently pins each part.

Before creating the destination, it streams and checks all 1,504 members:
1,503 payload files containing 1,122,304,460 bytes and the embedded manifest.
Every member must match its declared size, mode and hash. Duplicate names,
unsafe relative paths, links, sparse files and special members are refused.

Only `payload/r2/qualified-qemu/runtime/` is extracted: 171 regular files
containing 86,022,181 bytes. Writes use directory descriptors,
`O_NOFOLLOW` and exclusive creation.

| Runtime input | SHA-256 |
| --- | --- |
| QEMU executable | `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067` |
| Runtime manifest | `05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24` |
| Launcher | `ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6` |

## Use

Run with assertions enabled and an absolute output path outside the checkout:

```sh
python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py --output /absolute/work/qualified-qemu
python3 -I -S -B tools/restore_hia_qualified_qemu_v1.py --verify-only /absolute/work/qualified-qemu
```

`--check-capsules` admits the published inputs without restoring files.
An existing output directory is never overwritten.

Pass `runtime/run-qemu` as `--qemu` and
`runtime/usr/bin/qemu-system-x86_64` as `--qemu-binary`. Successful cached
verification returns both identities and `runtime_builder_argv` in JSON.

Fresh restoration calls the unchanged, source-pinned `qemu_qualification`
function from `tests/test_x86_ext2_dir_emit.py`. It checks that all 50 paths
reported by the captured loader resolve inside the runtime, invokes the
retained launcher once with `--version`, and rereads the complete runtime.
The required version is:

```text
QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)
```

The new report retains exact commands and streams, source identities,
runtime identities and capsule provenance. It records zero guest executions,
machine initializations, HIA compilations and global package installations.

Cached verification repeats complete capsule admission, exact runtime
inventory and file checks, and the original qualification function. Saved
observations are checked against those identities. It performs zero new
QEMU or loader invocations.

## Validation evidence

The final source passed fresh restoration and complete cached readback under
an audit hook rejecting process execution and file mutation during verification.
Two real cache corruptions were refused: changed launcher bytes with every
corresponding declaration consistently rebound, and a launcher symlink to
identical bytes outside the runtime. The original bytes and modes were
restored, and final complete readback passed with the original report hash.

New source and receipts are retained under
`validation/qualified-qemu-restorer-v1-20261228/`. Its evidence manifest
explicitly references the original capsule containing all 171 runtime files.

This establishes a reproducible emulator input. Kernel behavior is qualified
separately using the selected final ELF, actual guest observations and saved
semantic replay. Whole-Linux acceptance remains HOLD.
