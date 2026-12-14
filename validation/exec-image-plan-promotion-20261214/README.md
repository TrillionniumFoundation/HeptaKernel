# Executable image plan: evidence rebind and minimal main overlay

This read-only review targets main `2168e4edc2ca18996fa6df74a344779cea0af09b` and successful source `1180d2538e5c0d992ab38027c7f4335956a01803`. It changes no source, test, compiler, workflow, artifact or ref, and executes no repository program.

## Rebound original CI evidence

All **12 files / 346842 bytes** in evidence commit [b83578cd4ca387f574536f81fa7cdb498cfb8bed](https://github.com/TrillionniumFoundation/HeptaKernel/commit/b83578cd4ca387f574536f81fa7cdb498cfb8bed) were fetched again. Every exact Git blob, byte count and SHA-256 matches the original retained data. The manifest contains 11 payload members; the twelfth file is the manifest itself.

The [original job log API](https://api.github.com/repos/TrillionniumFoundation/HeptaKernel/actions/jobs/151783740362/logs) was fetched again. Its entire content is byte-for-byte equal to the retained log: **191030 UTF-8 bytes**, SHA-256 `825157602092a177bcca51cb0244b8e4b34f7fa522619d25aa3b1890c80f673e`. All **81** timestamped JSON texts and original line positions were independently compared, including the final exact **13789-byte** receipt, SHA-256 `c5c2fd49775797af89d6a40ab690acf8f5f8ade119eca448e865cb18984c3f96`. JSON observation count is not a native-entry count.

The actual result remains **3336 component entries**, 847 prepare / 2489 validate, strict **7 objects / 16 ABI records / 10 relocations / capacity24**, and standalone stack requirements **45760 / 49648 <= 65536**. The 32 caller controls and 19 provider fixtures are normal-return source programs using fully allocated buffers.

## Exact seven-file component overlay

[cc→1180 comparison](https://github.com/TrillionniumFoundation/HeptaKernel/compare/cc58073ab279f8ad483cfa2938867a76d5f2f04d...1180d2538e5c0d992ab38027c7f4335956a01803) has exactly these **seven additions**, and zero modification of any pre-existing file:

| New path | Exact Git blob | UTF-8 bytes |
| --- | --- | ---: |
| `src/disk_init_exec_image_plan.hepta` | `d9e3b02c3c454126c89f9ca4e2347d602cefe6d7` | 17261 |
| `compatibility/disk-init-exec-image-plan-abi.json` | `b4ef0fd451b7a18461534a22bb5c671f0923130a` | 9686 |
| `tests/disk_init_exec_image_plan_build_support.py` | `be79e7db293b70d30c6ba305c2aa7b57b929fa0f` | 25225 |
| `tests/test_disk_init_exec_image_plan.py` | `925f4ae914db3f2b1f09d5b106b617597652745e` | 48777 |
| `docs/native-disk-init-exec-image-plan.md` | `f2f9abb2454009489f27bf14ba9d453bd7b7fa41` | 9389 |
| `docs/native-disk-init-exec-image-plan-host.md` | `8011634bb476ad384fb1a62fd5ba1d7f651519ef` | 9249 |
| `.github/workflows/native-hia-exec-image-plan.yml` | `01cd9693165fd5053ada0e4c3dfd61a7c4840f4e` | 19666 |

[cc→2168 comparison](https://github.com/TrillionniumFoundation/HeptaKernel/compare/cc58073ab279f8ad483cfa2938867a76d5f2f04d...2168e4edc2ca18996fa6df74a344779cea0af09b) contains 55 paths: 53 evidence/documentation additions and only `README.md` / `docs/implementation-status.md` modified. It changes **no src, tests, tools, compatibility, arch, mk or workflow file**. It does not collide with any of the seven new paths.

## Existing provider closure

All six current-main original provider source files were fetched in full and independently SHA-256 matched to the successful builder's `ORIGINAL_SOURCE_SHA256` values:

- `src/disk_init_exec_fd_plan.hepta`
- `src/vfs_fd_exec_close.hepta`
- `src/elf64_load_metadata.hepta`
- `src/disk_init_elf_layout.hepta`
- `src/disk_init_elf_pages.hepta`
- `src/elf64_page_fill.hepta`

The exact original/derived distinction is retained: fd_close, metadata and fill use the existing pinned adaptation helpers; their raw repository source hashes are not mislabeled as the derived compilation source hashes. The original CI receipt binds the derived sources and complete resulting objects.

The main FD-plan builder, ELF-pages support, views bootstrap and views ABI reader were also fetched completely. They are existing unchanged dependencies. The component's source closure combines exact own paths, existing FD-plan and view/bootstrap inputs, ELF page/stack inputs and repository Python imports. These files all descend unchanged from the common cc tree; the inspected explicit input declarations do not name the two modified main index documents. No new provider file or later runtime95/96/97/98 ancestor is required.

This is a repository snapshot closure argument, strengthened by complete reads of the six provider sources and four direct support modules. The full 335 MB artifact ZIP/native source-input inventory was not independently extracted by this collector; no exact archived input-count claim is made here.

## Attribution after any future integration

The existing PASS belongs to **source1180, run49326517248/job151783740362**. A future main commit is a new source identity. Default execve59, physical mapping, FD/live-image publication, argv/envp, actual callback stack and architectural return remain unqualified; main's currently qualified runtime remains **87**. This standalone addition confers no new guest/runtime/full-Linux credit.
