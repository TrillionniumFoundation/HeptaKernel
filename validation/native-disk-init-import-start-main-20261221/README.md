# Fresh standalone import-start qualification, 2026-12-21

The restored native HIA `native_disk_init_import_start` coordinator passed a
fresh native build, independent native verification, the complete 2,600-attempt
host campaign, and independent saved-observation replay. All four commands
exited zero. The canonical execution is durable job
`1a2976b15fe-d253-2b6a` on `ai395`; its authoritative terminal state is
`succeeded`, with complete, durable, untruncated output.

This is a standalone component qualification. Guest executions are zero,
`runtime_qualified` is false, and full Linux acceptance remains `HOLD`.
Default runtime integration needs its own complete boot-stack proof and guest
qualification.

## Subject and source custody

The fresh run used base commit
`ba1e508cefbb831e3c1c736af154e9bc4e0890d7` plus the exact 11-file overlay in
`execution.json`. That implementation was committed as
`c36ea7486d1c4b9545bada17ed682b504e68dcd4` and integrated into published commit
`c27683b0481d42e7c3d1191ba514a2ef6e6fc180`.
`published-source-check.json` records a subsequent byte comparison of every
native input (188 files) and host input (194 files) against `git show` at that
fixed published commit. Both complete maps match. This comparison executes no
subject code and does not relabel the earlier run as a new execution.

The native source-map SHA-256 is
`3a84bcbae99f73c00d8ad7d4d330ac741a1e9012c33f25b94eb1224c3310b2f1`.
The host source-map SHA-256 is
`5c836500df40b980dfec04a1313a7509b04b4082fb5187642ccb2f70f01619b4`.
Each digest hashes the sorted, compact JSON mapping of relative path to file
SHA-256 retained in `source-inputs.json`.

The HIA body, ABI, original disjoint fixture, authoring derivation, finite model,
C observer and host harness were restored from standalone source
`54c39e4e3efd6813d023f5a33854c56c48453d67`. The earlier historical R3 campaign
belongs to `504b3ec9ead0dab4409fd79b713c9d28b57a6758` and contributes no execution
counts to this qualification.

### Two independent source domains

The unchanged original compact validator first rejected using the current
consumer tree as the compiler release tree. Its 53-file source map differed at
exactly `tools/check_disk_init_boot_stack.py`. The failed validator assertion and
the complete one-file comparison are preserved in `durable-jobs.json`.

The final run fetched public commit
`58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07` into a fresh independent source root.
All 53 original input hashes and the original compact lock were authenticated
before import. The builder retained a fresh copy and ran the original validator
in an isolated Python interpreter whose module path and root both identify that
copy. The original lock, compiler reports, compiler executables and validator
were not rewritten. Both the origin and retained snapshot are bound in the
native report and checked again during saved verification.

| Source domain | Identity |
| --- | --- |
| Public compact release commit | `58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07` |
| Original 53-file source-map SHA-256 | `7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2` |
| Original compact lock SHA-256 | `7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac` |
| Historical release stack-checker SHA-256 | `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37` |
| Current consumer stack-checker SHA-256 | `5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb` |

The actual linked consumer graph is measured by the current consumer checker.
The historical checker remains exclusively an input to the released compiler's
original qualification. The existing 65,536-byte capacity and
`3 * (C + 8) + 4096` policy remain unchanged.

## Native result

The build executed ten subject-object compiles and three native admission
calls. The resulting graph contains three objects, five ABI records, two
external relocations and three exports. Each graph object was compiled twice
with an empty `PATH`; both provider objects equal their independently rebuilt
original-provider baselines byte for byte. The caller retains the full-width
prepare-result guard, full-width refusal propagation, and original importer.

The complete linked shared object is 80,520 bytes, SHA-256
`dc63558c6b558be1ef1b9ff5bfdf4d205c02e5b6e091851405455e4fcc9f4a36`.
The stack analysis reaches 29 functions and checks all three exported entries.

| Export | Measured stack bytes, C | Policy requirement | Capacity |
| --- | ---: | ---: | ---: |
| `native_disk_init_import_start` | 20,440 | 65,440 | 65,536 |
| `native_disk_init_import_prepare` | 1,960 | 10,000 | 65,536 |
| `ext2_vfs_import` | 20,024 | 64,192 | 65,536 |

The coordinator fits the policy by 96 bytes. This margin does not include a
future surrounding runtime call chain; that chain requires separate analysis.

The qualified producer executables used by this run are:

| Producer | SHA-256 |
| --- | --- |
| Core | `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54` |
| Disjoint preparation provider | `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07` |
| Subviews importer provider | `dd609e758f62423ca3484b534f10776fd358c9c5c24ef25a1b05ea145717fd4e` |
| Compact coordinator | `cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f` |

## Host result and accounting

| Observation class | Count |
| --- | ---: |
| Ordinary original-provider calls | 2,451 |
| Ordinary successful results | 1,881 |
| Ordinary refused results | 570 |
| Ordinary history calls, included above | 24 |
| Controlled-provider calls | 124 |
| Protected-root normal returns | 24 |
| Expected protected-root fault control | 1 |
| Total component attempts | 2,600 |
| Total normal component returns | 2,599 |

The ordinary campaign checked 20,607,748,194 complete root bytes. Controlled
providers recorded 100 preparation calls, ten importer calls and 40 high-word
preparation refusals. Controlled providers are explicitly separate from the
original-provider graph. Original-component attempts total 2,476; controlled
attempts total 124.

Independent saved replay returned `PASS` with complete observation replay and
zero additional native entries or guest executions. Fixture images, external
tool output, journals, compressed complete-root observations, protected-child
results, objects, admission inputs/outputs, and linked images are retained in
the archive. No sampling or replacement of complete observations was used.

## Retained evidence

`qualification.tar.xz` is **11,423,428 bytes**, SHA-256
`6a207ae4ed95eaff61ab2358fcddf3a726c39a30c31db08070787382276f3bb3`.
It contains 1,061 regular files and 116,639,443 uncompressed file bytes:

| Archive directory | Contents |
| --- | --- |
| `qualification/` | All 811 files from the canonical native and host execution directory, including retained compiler-source snapshot and native input copies |
| `consumer-source/` | All 194 native/host source inputs, plus the contemporaneous documentation and standalone make fragment |
| `release-origin-source/` | All 53 original release inputs and the unchanged original compact lock |

The two informational documentation/make snapshots are outside the qualified
194-file source set. Published documentation and top-level make integration may
differ without changing the qualified inputs. All report bytes and absolute
paths are preserved as recorded.

| File | Purpose |
| --- | --- |
| `native-report.json`, `host-report.json` | Unchanged copies of the canonical reports also present in the archive |
| `execution.json` | Actual public-source recovery commands, source overlay identities, four qualification commands and exit codes |
| `execution-launch.py` | Exact canonical driver, including its fixed source payload |
| `source-inputs.json` | Complete derived native and host source-hash indexes |
| `published-source-check.json` | Exact input equivalence to published integration commit |
| `durable-jobs.json` | Authoritative terminal states and complete stdout/stderr receipts for setup failures, source diagnosis, prior run, canonical run and packaging |
| `archive-check.json` | Whole-archive identity and local verification of 655 report-bound retained file identities |
| `transfer-receipt.json` | Fixed remote file version and all 175 individually SHA-256-checked chunks |
| `package-evidence.py` | Exact packaging procedure; it adds no subject executions |
| `SHA256SUMS` | Hashes of every other top-level evidence file |

The transfer used 16 independent readers. Six remote-helper responses were not
valid JSON; only those missing chunks were read again with the same pinned file
version. All 175 chunks and the assembled archive matched their expected hashes.
This was evidence transfer, with no repeated qualification or subject entries.

External qualified compiler directories and system tools remain dependencies;
the archive retains their reported identities but does not duplicate their
complete installations. `archive-check.json` distinguishes these external
dependencies from files verified inside the archive.

## Earlier attempts remain separate

The three setup failures stopped before subject-object compilation or host
entries: a partial-clone local-copy failure, a changed parent-checkout identity,
and the original compact validator's correct source-map refusal. The subsequent
read-only 53-file comparison identified the single changed checker.

Job `1a297678e96-d253-2b3f` completed an earlier 2,600-attempt campaign using the
isolated release-source design before the final explicit validator-module-path
assertion. Its terminal state and complete command output are retained for
attribution. Its calls are not added to the canonical counts above. The final
job used a fresh public release checkout, the final helper, and fresh output
directories for all four qualification stages.

## Verification and reproduction

From this evidence directory, verify the published bytes with:

```sh
sha256sum -c SHA256SUMS
tar -tf qualification.tar.xz
```

For a fresh execution in another checkout, follow the exact public-release
source recovery and compiler prerequisites in
[`docs/native-disk-init-import-start.md`](../../docs/native-disk-init-import-start.md).
Pass the restored release tree explicitly as `--compact-source-root`; run the
native build, independent native verification, host campaign and independent
host saved verification. Use fresh native and host output directories.

The exact previously executed commands and paths are in `execution.json`.
The saved verifiers intentionally bind their original absolute source, output,
compiler and tool identities. Merely extracting the archive at a different
path does not constitute successful replay. The recorded saved-verification
results are the two independently executed zero-exit commands in the canonical
job; fresh execution at new paths creates new reports with their own identities.
