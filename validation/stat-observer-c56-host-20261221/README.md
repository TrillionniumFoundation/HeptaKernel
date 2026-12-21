# c56 stat observer: isolated host preparation

## Publication timing

This records the completed host campaign at its original source and runtime
identities. After that capture, both acceptance82-r2 workers received cancellation
requests and ended with SIGTERM. Their 14 completed primary results are retained;
the remaining 68 targets are carried into the separate acceptance82-r3 plan.
No cancellation actor or reason was recorded. References below to the running
R2 matrix describe the state at capture time. The deferred commands were not run
here; their original-path input must be replaced by the actual verified report
from the continuation before use.

The archive preserves the original README and all original evidence. This outer
README adds publication timing. `publication-readback.json` records an additional
check of all 24 payload files plus the manifest, with zero new host or guest tests.

## Result

**18 host oracle tests passed** on ai395: 12 root/normalization tests and 6 metadata-boundary tests. This campaign executed **0 HIA native calls and 0 guests**. It did not modify the canonical source tree, the 553 frozen runtime inputs, or the running acceptance82-r2 matrix.

The observer updates are exactly seven Python files from [commit c56c19c7d153fc52d3b41705429905995be1c0d0](https://github.com/TrillionniumFoundation/HeptaKernel/commit/c56c19c7d153fc52d3b41705429905995be1c0d0), parent 673d9054a4e0e5b2f7bb5f2d42effa07be0ca186. Every Git blob identity was checked before installation. The workflow change was reviewed but not installed.

- Canonical source: /home/qq/heptakernel-279157f5dc56/source
- Observer source: /home/qq/heptakernel-279157f5dc56/stat-observer-c56/source
- Runtime report: /home/qq/heptakernel-279157f5dc56/runtime101-current-r2/report.json
- Runtime report SHA256: 50baa4bea99514c311c88b2cbb5438a956b3d4cf298ee3485e604f230c406ddf
- Runtime image SHA256: 36f0c7f7ac0546b8c213d8d3b20f6f93cdc05c36a3c3e69c71e58ef07000b181
- Successful job: 1a299cdf3fe-d253-4fb5
- Successful report: audit-r2/report.json, 7719 bytes, SHA256 17b11463d4ec37405ffdc9b6ee87c2acee79343c34170af228bfd64ca4b77c0f

The preparation copied 3,428 tracked project files. Historical validation archives outside the frozen input set were excluded. All 553 actual runtime source_inputs were present in both trees and checked against their original receipts before and after testing. All copied source files and seven observer updates were reread after testing.

## Source boundary

All eight code/CI paths changed by c56 are outside the actual 553-input runtime set. The three existing Python files in the canonical tree match the parent commit's blobs; the four added Python files were absent there.

| Path | c56 Git blob | Frozen input |
| --- | --- | --- |
| tests/disk_init_owned_stat_runtime_support.py | 9f626ca16153efe07b43824542b47d42f0e1a90d | No |
| tests/test_disk_init_owned_stat_metadata.py | ebea298e722219b0735f0f5346c6b3f68c0cfead | No |
| tests/test_disk_init_owned_stat_metadata_oracle.py | 068706e2d375b71affef1883ae11c72171e46eb8 | No |
| tests/test_disk_init_owned_stat_root_oracle.py | 8e1b8f6738e734c5aa8bf2c5d1f72e08df03b0b0 | No |
| tests/test_disk_init_owned_stat_runtime.py | 31274e901368011cd0165667adfc81db2a4030ee | No |
| tools/run_disk_init_owned_stat_metadata_observer.py | 1ed9e0c6a0bc697f5adeaf708b0631c92b528c9d | No |
| tools/run_disk_init_owned_stat_observer.py | bc8e58c05363eaf9785122808cb7f86e2b648f08 | No |
| .github/workflows/native-ext2-vfs-syscall.yml | 44169ec4eedc789c4b88dc9f67de2693111a05bf | No; not installed |

The unchanged producer maps stat/lstat to newfstatat with number 262, AT_FDCWD, pathname word 32, staging output word 40, and flags 0 or 0x100. This is recorded in tools/author_disk_init_usercopy_frame.py. The corrected observer follows that mapping.

The directory record is independently packed from compatibility/native-vfs-newfstatat-abi.json: device 1, inode 3, nlink 2, mode 040755, size 96, block size 4096, and zero allocated blocks. No native output buffer supplies the expected bytes.

The retained pathname owner still rejects its four original fixtures. Only stat/lstat of "/" and "//alpha" have declared differences. Their family, group, label, syscall number, pathname, old -95/no-write result, and new success phase are all constrained. Every other differential retains its original equality checks. The six metadata-oracle tests enumerate 33,321 model fixtures and require exactly those four differences.

## Actual test execution and retained first failure

Each test file ran in a fresh isolated Python process through audit-r2/module_probe.py. Exact argv, output receipts, and return codes are in audit-r2/report.json. The probe records actual repository module paths/hashes, subprocess arguments, and named-library load attempts. All repository imports came from the observer copy. The tests used binutils to assemble and inspect ordinary user ELF input; the ELF was never executed.

Equivalent direct host-test commands:

    python3 -I -S -B /home/qq/heptakernel-279157f5dc56/stat-observer-c56/source/tests/test_disk_init_owned_stat_root_oracle.py
    python3 -I -S -B /home/qq/heptakernel-279157f5dc56/stat-observer-c56/source/tests/test_disk_init_owned_stat_metadata_oracle.py

The first attempt remains in audit/. Its audit wrapper omitted the read-only objdump executable, so five complete-model tests were stopped and seven data-only tests passed. This was a harness error. audit-r2/ adds objdump to the probe's exact binutils vocabulary and reruns all 18 tests. The observer sources, original tests, native verifiers, and frozen inputs were unchanged. The original failed report, full stderr, and module origins remain intact.

## Inferences about pending matrix targets

These are source-review predictions, not claims that the corresponding current matrix targets have already executed or failed:

| Target | Expected old-observer incompatibility |
| --- | --- |
| test-disk-init-owned-stat-runtime | Variant B retains old cwd/repeated-slash expectations and regular-file packing for the virtual directory record. |
| test-disk-init-owned-stat-metadata | Four normalized stat/lstat fixtures differ from the retained raw pathname owner. |
| test-disk-init-owned-path-runtime | Variant D expects -95 for empty AT_FDCWD, while the component contract returns the fixed resident root. |

test-disk-init-owned-path-caller uses test_disk_init_owned_path_frame.py and is outside this change. Open, iovec, piov, piov2, fionread, and cloexec consumers explicitly pass their own memory_oracle and disable metadata qualification when they reuse the common observation functions. Those functions were unchanged by c56. The original path-stat/newfstatat/fstat tests are not relaxed.

The matrix keeps its original outcomes. Future independent observer receipts must supplement the same bound runtime image without overwriting an original failure or claiming that all 82 targets are complete.

## Deferred commands, not executed here

The metadata observer requires a genuine original-path report from the canonical source domain. The running matrix is expected to create:

/home/qq/heptakernel-279157f5dc56/acceptance82-r2/results/disk_init_owned_stat_metadata_test_output-original-path/report.json

It did not exist at source-audit time. Wait for and strictly verify that report before the metadata command. An external 2a79 source-domain report is not a substitute.

    stat_observer=/home/qq/heptakernel-279157f5dc56/stat-observer-c56/source
    stat_native=/home/qq/heptakernel-279157f5dc56/source
    stat_runtime=/home/qq/heptakernel-279157f5dc56/runtime101-current-r2/report.json

    python3 -I -S -B "$stat_observer/tools/run_disk_init_owned_stat_metadata_observer.py" \
      --runtime-source-root "$stat_native" \
      --runtime-report "$stat_runtime" \
      --original-path-report /home/qq/heptakernel-279157f5dc56/acceptance82-r2/results/disk_init_owned_stat_metadata_test_output-original-path/report.json \
      --output /home/qq/heptakernel-279157f5dc56/stat-observer-c56/metadata-after-original-r1

Both overlay tools retain the original native verifiers, require all 553 observer copies to match the original inputs, and record module origins and verifier function identities. The following guest commands use separate unused output directories, four guests each. Neither command was launched in this campaign.

    stat_qemu=/home/qq/heptakernel-hia-8fc1-20261218/qualified-qemu/runtime/run-qemu
    stat_qemu_binary=/home/qq/heptakernel-hia-8fc1-20261218/qualified-qemu/runtime/usr/bin/qemu-system-x86_64

    python3 -I -S -B "$stat_observer/tools/run_disk_init_owned_stat_observer.py" \
      --runtime-source-root "$stat_native" --runtime-report "$stat_runtime" \
      --qemu "$stat_qemu" --qemu-binary "$stat_qemu_binary" \
      --output /home/qq/heptakernel-279157f5dc56/stat-observer-c56/output-runtime-r1

    python3 -I -S -B "$stat_observer/tools/run_disk_init_owned_stat_observer.py" \
      --runtime-source-root "$stat_native" --runtime-report "$stat_runtime" \
      --qemu "$stat_qemu" --qemu-binary "$stat_qemu_binary" --owned-paths \
      --output /home/qq/heptakernel-279157f5dc56/stat-observer-c56/owned-path-runtime-r1

## Delivery scope

The evidence bundle contains the copy and frozen-input manifests, exact seven-file source packet, both probe versions, initial failure, successful full logs, module-origin reports, and source readback. It does not duplicate the native runtime object tree. MANIFEST.json records each member's size and SHA256; readback.json records archive verification.

This delivery closes isolated host preparation. Native metadata execution, guest requalification, original matrix outcomes, default integration, and full-Linux acceptance remain separate work. Full-Linux acceptance remains HOLD.
