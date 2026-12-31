# Atomic32 conditional first build

This is a completed **build checkpoint** for the six conditional helpers. The original operation and build reports both have status `PASS`. There were **two actual HIA compiler invocations**, **zero C compiler invocations**, **zero native subject or reference calls**, and **zero guest executions**. The previously qualified CAS32 provider was reused; its compiler and qualification campaign were not rebuilt or rerun.

## Frozen inputs and minimal specialization

The HIA source is the exact 4,812-byte source from Git blob `45cf5e05bc496d200a909273ba5e737fd6c2d441`, SHA-256 `28205f14415e71bae81994286df3eb08a9b1282ee25b86dc936c29795a62041a`.

The builder is a specialization of the published atomic32 core builder `b35175f93156bd70d9afea4e22ddf5f636fe16bc`. The complete [diff](builder-specialization.diff) changes component names, the expected export count from 23 to 6, and the expected DWORD CAS count from 12 to 8. It preserves the complete original provider admission, original and retained file identities, provider inventory, every CAS return-normalization check, and the final input/output readback. The baseline is also retained in this directory and in the archive.

The executed builder is `0643b85b1e76d7ec80068c1f6fcc7f50438eb44d` (12,076 bytes; SHA-256 `eabd7c61038452a092220d868b4a0486aad92c24896c48fb41e6930f47802c6a`). The [operation runner](run_build_v1.py), blob `7728ee506ada9694c8cfa12072a1c275ef8a64b8`, was persisted before execution.

## Actual results

| Observation | Result |
| --- | --- |
| Original and retained provider admission | Equal; 1,793 files and 79 directories retained |
| Actual HIA compiler invocations | 2; both with an empty `PATH`, exit 0, and empty stderr |
| Compiler outputs | Byte-identical 4,440-byte ELF objects |
| Exported functions | Exactly `f0` through `f5` |
| Locked CAS instructions | 8; every operand is DWORD |
| CAS return normalization | 8 immediate `mov eax,eax` instructions |
| Undefined object symbols | None |
| Shared library link | Exit 0 |
| `-O` / `-OO` entry controls | Both exit 1 before output creation, with the exact assertion-required diagnostic |
| Final source/provider/tool/artifact readback | Passed |
| C/native/guest execution | 0 |

The object SHA-256 is `cb79f82d4ecd619d88b567e5cd5e11c2eb8183f889c7c5666c33138d380bd9c8`.
The 13,232-byte library SHA-256 is `79d6bce16eb562dd085e31e640f6e8fd59014f95f0db30dbb34e15436e556346`.
The 3,652-byte library text SHA-256 is `dd8e0b09cbf0be3453696e91128c2ac28bf9cb23b4951f411d24220d0a7c48b9`.

Read the [original operation report](operation/report.json), the [original full build report](build-r1/report.json), and their adjacent stdout/stderr files for the actual argv, terminal status, provider bindings, tool identities, and complete observations. The 1,293,918-byte build report was preserved as raw bytes; it was not parsed and reserialized for publication.

## Complete retained archive

The [parts manifest](capsule/parts-manifest.json) binds 34 consecutive binary parts totaling **5,996,422 bytes**, reconstructing `atomic32-conditional-first-build.tar.gz` with SHA-256 `c8cdd7deb8ee50444088ccf1b58094e00cfb66333ba9c95b0af0fa8fcb5cd1c0`.

The [archive index](archive-index.json) describes **1,830 regular files and 89 directories**, or 1,919 members, totaling **35,017,035 file payload bytes**. Every archive member was read back against the original file bytes and mode, then the complete original tree was inventoried again without change. See the [archive readback report](archive-readback-report.json) and the [sealer](seal_build_v1.py).

Original modes are evidence: 1,783 files have mode 0400, 10 have mode 0500, 36 have mode 0644, and one library has mode 0755; 67 directories have mode 0700 and 22 have mode 0755. The repository copies of individual readable reports use normal Git file modes. A restoration of the retained archive must use the member modes in the archive/index.

This checkpoint does not establish host behavioral differential qualification, concurrent helper behavior, general memory ordering, guest integration, production adoption, or full Linux acceptance. The prior [source checkpoint](../../docs/linux-atomic32-conditional-v1.md) and its source/model observations remain historical evidence; this first build adds compilation and link evidence only.
