# Complete 24-object joint admission static stack evidence

The actual independent maximum invocation is **35360 bytes**. The unchanged **3 × raw + 4096** policy requires **110176 bytes**.

| Candidate | Actual status | Exit |
|---|---|---:|
| 65536 | MARGIN_INSUFFICIENT | 1 |
| 262144 | STATIC_STACK_PASS | 0 |

All **32 exports**, **417 native functions**, **118409 native instructions**, **31 external rel32 calls** and whole **761103-byte .text** are bound. The decoder returns 118437 instructions, including 28 exact inter-object NOPs. The export union leaves zero native instructions unreachable. All **19 data-only controls** actually pass their stated positive or refusal expectations.

The admission entry's bound is 35360 / 110176; the independent abort entry is 20160 / 64576. Their bounds are not summed. See [the full proof document](../../../docs/exec-joint-path-admit-static-proof-v1.md), public-export-bounds.csv and entry-longest-paths.json for all public bounds and both complete maximizing chains.

## Whole original evidence

The 20 parts form one **3827884-byte XZ stream**, SHA256:

`f439537a9b11e9a3cbab472ed28a44641a1c811955cfd7e8449cea66b65b9cfa`

It contains **17328 regular files** and **456709837 payload bytes**. The fully decoded tar is **476897280 bytes**, SHA256:

`c2cd767b432d387f4ec575ccaa2426f2c94729c74031bb878dcd997d16804076`

The capsule preserves the complete successful build and both original capacity runs, every full copied and mutated control input, every original control stdout/stderr and exit, the exact checker and test source, and the original Analyzer and policy. It includes full disassembly and instruction/function reports. The separate build-v2 capsule additionally retains all selected compiler payload bytes and the exact receipt relocation.

The raw complete member manifest is 4719240 bytes with SHA256 `4bf2c504b90df869e2f9cecb0fe428e520e4d1354269e5e523eed94f39b110fd`. It is stored as manifest.json.xz, **110160 bytes**, SHA256 `37d4126c66fa06db38f6a273e2dfe1e9eee1742908a131bc3d728014290b4599`. The restorer pins both identities and caps the decompressed manifest at its exact size.

The published-parts restoration was actually run in a fresh independent directory. All 17328 file bytes and recorded modes were verified again. The original command and output, the complete compressed readback inventory and its exact raw/compressed identities are retained here. Source and case evidence were not replaced by summaries.

## Restore every file without executing generated code

All twenty parts, parts.json, manifest.json.xz and restore.py must be in the same directory. Choose an absolute output that does not exist and has sufficient space.

```sh
python3 -I -S -B validation/exec-joint-path-admit-static-v1-20261231/stack-v1/restore.py \
  --output /absolute/fresh/joint-admission-stack-evidence
```

The restorer verifies each part, the aggregate compressed hash, exactly one complete XZ stream, the full indexed member set and each complete payload. It refuses links, special files, repeated or unsafe names, unknown members, changed modes, trailing nonzero tar data and concatenated/trailing XZ data. Archive I/O uses at most 65536-byte buffers; only the separately bounded 4.7 MB manifest is assembled for its JSON inventory. It does not materialize a 477 MB tar buffer.

Restored files are inert. Restoration invokes no compiler, native subject, guest or generated library. Its sibling .readback.json records every observed regular file. Directory scaffolding is generated; original regular-file modes are preserved.

## Read exact reports directly

report-65536.json.xz and report-262144.json.xz hold the complete original numerical reports. controls-report.json.xz contains the complete original 19-case control report. direct-report-index.json records each compressed identity and the original complete JSON size/hash. These files are convenient copies of the identical report bytes in the full archive.

## Repeat the read-only numerical analysis

The restored source directory contains the checker and its two original pinned Analyzer/policy files. The build contains all frozen reader definitions and original native artifacts. The checker maps recorded absolute paths into the supplied relocated evidence root.

```sh
python3 -I -S -B /absolute/fresh/joint-admission-stack-evidence/source/tools/check_disk_init_exec_joint_path_admit_stack_v1.py \
  --evidence-root /absolute/fresh/joint-admission-stack-evidence/attempt-02/build \
  --output /absolute/another-fresh/stack-262144 \
  --candidate-bytes 262144
```

Use another fresh output for candidate 65536; its expected margin rejection is exit 1. Input corruption and unsupported analysis stay FAIL and must not be treated as margin rejection. The CLI runs the installed host objdump once, records the actual Python/decoder identities, and never loads the linked ELF. No compiler is repeated.

The control suite can be repeated using the restored source/tests/test_disk_init_exec_joint_path_admit_stack_v1.py and a fresh output. It operates on independent full evidence copies and Python readers; generated code is never executed. Its storage requirements include those complete copies.

## Qualified scope

The original 262144-byte syscall/IRQ capacity is unchanged. The 65536 case is a diagnostic, and the separate 16384-byte fault stack has no new qualification. The full external caller, exception delivery, IRQ/NMI paths and concurrent stack consumers remain outside this graph. UD2 ends a modeled synchronous path; actual fault-handler depth is not included.

The complete 160-byte raw input, 122880-byte current context and 522800-byte workspace are external storage. Unique linear lease ownership, resident/disjoint roots and the exclusive synchronous interval remain preconditions. Physical materialization, actual page-table publication, full terminal settlement and live syscall integration are separate obligations.

runtime_qualified and default_runtime_adopted remain false; full Linux acceptance remains HOLD. The lost first v1 build attempt remains UNKNOWN_NOT_RESUMED. All numbers here belong to the distinct successful fresh v2 / attempt-02 graph.
