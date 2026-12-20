# Runtime102 stopped-attempt custody and saved-evidence reread

This directory preserves three failed local build attempts, a failed saved-evidence reread, its corrected reread, and a source comparison. It grants **archive custody and saved-readback credit only**. The failed builds remain failures. It does not qualify a new published08 guest execution, the complete runtime matrix, or the full Linux rewrite.

The machine-readable summary is [report.json](report.json). The complete raw-archive inventory is [archive-catalog.json](archive-catalog.json).

## Exact source attribution

| Evidence | Source commit | Result and scope |
| --- | --- | --- |
| First local setup attempt | `09600140ff289e883da97cf964d3a2100e647ede` | FAIL: the sparse checkout lacked a declared VFS reference input. |
| Second local image-build attempt | `09600140ff289e883da97cf964d3a2100e647ede` | FAIL: subprocess exit `-9` after 1,027.742897411 seconds; no verified image or guest result. |
| Published08 local image-build attempt | `08d57414db984fce69e5bd028c38cb8b01abc1bd` | FAIL: subprocess exit `-9` after 1,063.665388468 seconds; no verified image or guest result. |
| Retained runtime102 evidence and current saved reread | `09600140ff289e883da97cf964d3a2100e647ede` | Original guest evidence retained; the complete saved reread passed after restoring the original decoder environment. |
| Input comparison | Both commits above | The 622 previously declared runtime102 guest inputs have identical bytes. No new execution credit follows from this comparison. |

The captured negative exit codes establish SIGKILL termination. Available observations do not prove its cause. No out-of-memory conclusion is used to convert these failed builds into successful ones.

Exact commands, elapsed times, exit codes, orchestration logs and combined build stdout/stderr are retained under [stopped-local](stopped-local). The two SIGKILL build logs are empty files, preserved with their original zero-byte identities. The source comparison retains every compared filename, byte count and digest in [source-comparison/report.json](source-comparison/report.json). Its normalized identity is `19644636bc3d4c412608f4c57b7399638f9a6ab035f3ff8e11e2a3c76f4be260`.

## Complete failed-attempt archives

| Archive | Compressed bytes | Verified file members | SHA-256 |
| --- | ---: | ---: | --- |
| `frozen096-missing-reference-r1.tar.gz` | 16,325 | 6 | `d93696fa6c538ebdddfbe6c0cb476d02a2e36e1f86ec0710b7a9b55854fc6d63` |
| `frozen096-sigkill-r2.tar.gz` | 103,571,354 | 14,342 | `f413fffa3c1d90bdbb5cfcc8f72507d99526e3bd4c11b3093c44cc5aca388fb8` |
| `published08-sigkill-r1.tar.gz` | 96,978,761 | 13,660 | `f0690f8222127d72f295651b65ec82c0aaa17161eb0d87982e60de67ed92620a` |

The small setup-failure archive is included under [archives](archives). The two larger raw archives are retained separately; they are not reconstructed from the selected logs in this directory. Their complete member manifests are included as deterministic gzip files under `stopped-local`. The catalog binds both each compressed manifest and its exact uncompressed bytes. Each raw archive contains the same uncompressed manifest as `MANIFEST.json`.

Member counts exclude that internal manifest. Every other archive member is a regular file with a captured byte count and SHA-256. Complete member readback passed before reclamation of the inactive generated output directories. The archive bytes, member manifests, source checkouts, qualified producers and remote outputs were preserved. [custody-report.json](stopped-local/custody-report.json) records the original archive creation; [reclamation-report.json](stopped-local/reclamation-report.json) separately records the later space recovery, after all archive and original member identities were checked again.

Once all three named raw archives are available in one local directory, verify them without extracting or executing their contents:

```sh
python3 -I -S -B verify_retained_archives.py --archive-dir /path/to/retained-archives --output archive-verification.json
```

The verifier hashes the whole compressed files, checks the compressed and embedded manifests, streams every member, rejects non-regular or duplicate members, and requires the exact member set. Its result remains `PASS_ARCHIVE_CUSTODY_ONLY`.

## Decoder mismatch and corrected complete reread

The first current reread failed at the unchanged stack receipt equality check. The full [failure report](reread096/first-decoder-failure.json), [stderr](reread096/first-decoder-failure.stderr), and [diagnostic output](reread096/decoder-diagnostic.stdout) are retained. The comparison found the decoder identity differed; the numerical stack measurements and critical chain matched.

The initially selected system decoder was `/usr/bin/x86_64-linux-gnu-objdump`, SHA-256 `3df41b6f5929f1f3ae1d932ef6bffbde1333451808263bdccf2d6c43a14d5bd5`. The saved proof used the compatibility decoder with SHA-256 `96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`. The corrected run restored its original executable search path and shared-library path. It did not change the verifier or suppress the identity assertion.

The corrected [verification receipt](reread096/corrected-verification.json) passed. The complete [independent reread](reread096/independent-reread.json) reread 4,216 original files, all 14 original case reports and all 18 original machine snapshots. It retained all 104 metadata controls, the original transport and timer checks, and complete request and timer observation comparisons. The 14 released producer identities, 622 source inputs and locked QEMU identities remained unchanged. This operation launched no compiler, native entry or guest.

The independent reread report SHA-256 is `70c2ba7bd2d916576d91db06df07117c57fa6a9d59315d3e50bf4a1dd373d475`; it is byte-identical to the original saved reread report. The corrected aggregate verification receipt SHA-256 is `84b4ac79b14032032426f39b622798648b803188c9344fd739b93230030b77ac`. The first failed aggregate receipt remains separately bound by SHA-256 `35c2aacac815d89959e7594bcadf63fb5b46bb4fa6666c697f25a06088e8e406`.

## Remaining acceptance boundary

These receipts do not replace a fresh guest campaign at the published source, the original complete runtime matrix, or the broader Linux acceptance gates. `runtime_qualified` and `full_runtime_matrix_qualified` remain false; `full_linux_acceptance` remains `HOLD`. No source, compatibility lock, original verifier, negative control or production policy was modified for this evidence package.
