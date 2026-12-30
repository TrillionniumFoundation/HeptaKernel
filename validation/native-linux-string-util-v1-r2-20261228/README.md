# Linux string-util: retained R1 history and qualified R2 observations

This package preserves the original source, input and output bytes for
skip_spaces, strim, strreplace and sysfs_streq. The qualified source revision
was published at 98776faa1fb29dcd3c721ca5412d4dde4eacd57b. It is ordinary host qualification;
default kernel adoption remains **false** and full Linux acceptance remains
**HOLD**.

## Completed original stages

R1 source interpretation passed 3,846 calls. Its first formal disjoint subject
compile nevertheless exited 2 with empty stdout/stderr; the core admission
gate and target were not reached. Six separate diagnostic compiler calls had
exit codes 0, 0, 2, 0, 0, 0. Separating the left and right view-origin join
produced the same complete object as the subsequent formal R2 build.
The old source, failed report, diagnostic inputs/ELFs/logs and the correction
to the diagnostic instruction-count wording are all retained.

R2 kept 77 of 85 snapshot files byte-identical and changed eight, including
identity pins and prose. Its author rejected 27 structural and 21 typed
controls, including the complete old-source origin-join counterexample.
The original 3,846 source calls and synthetic-only campaign remain distinct
from native execution.

The actual native campaign made **4,177 HIA calls**, **4,177 C wrapper calls**
and **4,177 getter calls**: 3,822 ordinary, 264 geometry, 21 same-allocation
reuse, 67 protected-child and three deliberately wrong-variant observations.
The C counter observed **3,906 entries into original algorithms**. Its upper
word is fixed zero and is not a WARN counter. There are **25,062 attempt/return
events plus six caller updates**. Updates are not target calls. The complete
actual roots, guards, mapped-page observations, child outcomes, loaded text,
13 actual C dependencies and all four build artifacts remain original bytes.
Native intermediate machine stores are not claimed; source-interpreter ordered
stores and native before/after roots are different observations.

The sole independent public saved replay bound all **898 read inputs**,
recomputed four builds and 16 export paths, rejected **494 malformed records**
and blocked four execution probes. It ran four static decoder subprocesses
with four paired posix-spawn records and made zero new target, C, getter,
compiler, library-load or protected-target-child calls. No additional producer
replay was run.

## Exact byte retention

There are **7,641 logical files** backed by
**3,726 complete content-addressed payloads**.
Logical files keep their original absolute path as a label; paths are not
rewritten inside old reports. Every archive payload has its full byte length,
SHA-256 and Git blob identity. Complete /usr prerequisite identities are
listed separately, without claiming their executables are archive members.

The public retention-manifest.json is identical to the first archive member,
manifest.json. Other members are objects/<full SHA256>. Equal payloads are
stored once; every original file can be recovered byte-for-byte.
No observation, failed phase, field or integer has been removed for compression.

The process-observations.json.gz expands to complete original acquisition
documents stored as raw_utf8 strings plus derived process linkage.
Each string preserves the original document's UTF-8 and integer lexemes.
The process-observations-format.json gives compressed and uncompressed
length/SHA-256/Git identities. Gzip mtime is zero. Raw original receipt files
also remain ordinary logical members of the archive. Missing terminal or
launch observations, if any, are explicitly recorded rather than replaced
with invented outcomes. Protected native children are not durable H jobs.

## Reassemble and read every member

The complete XZ stream has 10,709,888 bytes and SHA-256
0cf06bb509cff6aa5869807ea8a4b21ec80805d05f4074b62211acbce5e4f4fc. It is split without changing any byte into
3 consecutive parts of at most 5 MiB. The descriptor
records their offsets, sizes, SHA-256 and Git blob identities.

    cat evidence.tar.xz.part-* > evidence.tar.xz
    sha256sum evidence.tar.xz

From the repository root, run the standalone byte reader:

    python3 tools/retain_linux_string_util_v1_evidence.py \
      --verify-archive validation/native-linux-string-util-v1-r2-20261228/archive-parts.json \
      --expected-sha256 0cf06bb509cff6aa5869807ea8a4b21ec80805d05f4074b62211acbce5e4f4fc

This reader validates each complete part, the joined XZ identity, canonical
archive metadata and every complete member. It extracts no files, imports no
project module and runs no interpreter, oracle, static proof, decoder, compiler
or target. The archive-reader-result.json records the package producer's actual
complete-member read. It does not count as another native or public saved
qualification campaign. The summary.json states retained original counts and
retention-only scope; checksums.sha256 covers the public validation files
other than itself.
