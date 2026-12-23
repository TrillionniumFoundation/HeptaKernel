# B9 R2 ordinary saved graph audit

The exact reviewed script completed once on desktop in job `1a2a119efa2-d253-f5ea`: exit 0, PASS, stdout 564 bytes and stderr 0. It ran the original ordinary builder's `--verify-report` path in the auditor process. One precisely whitelisted read-only objdump process produced a complete retained 378,264-byte .text input and 5,096,628-byte stdout; stdin and stderr were empty, and its exit was 0.

## Result and scope

All 360 declared source files, 419 frozen graph artifacts including the report, and the exact 43-file original qualified-tool closure were bound before and after verification. The actual helper phase read all 360 source files and all 419 artifacts. It directly consumed 16 qualification files; the separate complete 43-file closure was fully checked. The audit observed 170 project modules, no missing declared reads or loaded modules, and no outside project source reads.

All 11 export stack paths passed the unchanged policy:

`required = 3 * (complete_body_bound + 8) + 4096 <= 65536`

The maximum-demand replay path requires 65,104 bytes and retains 432 bytes of margin. Probe requires 64,816; dispatcher 59,728; standalone read 46,864. These ordinary graph bounds do not establish any guest or whole-system caller stack.

This saved audit added 0 HIA compilers, 0 native gate executions, 0 native-library loads, 0 subject calls, 0 privileged operations, and 0 guests. The input graph's 15 compiler processes and one gate remain historical graph execution. Packaging is file I/O only and adds no decoder or subject execution.

## Exact published dependency

Repository: TrillionniumFoundation/HeptaKernel  
Graph commit: `7ba3996fb8c60f55c88d0d0b0fb1dbb69ff3f52e`  
Graph prefix: `validation/native-ext2-regular-fd-read-dispatch-v1-20261222/objects-r2`

- Archive actual Git blob `0586e21168ee50aa806fc68e37284bff1ae9deae`: 3,343,156 bytes, SHA256 `645c2a93719799bb1e09aafd5cafca5fbbb61343bc7b3d932ae999505b043993`.
- Manifest actual Git blob `92a31c815128ac17fb9e4aa9797e52cead36f2d9`: fetched completely from the exact commit and matched to the local manifest's full Git identity.
- Original graph report: 1,096,981 bytes, SHA256 `37cda653a2390ad5de60a25ff1fe8fc59a6d1485c6071ec93b0005e461d62c05`.
- Original linked ELF: 396,584 bytes, SHA256 `3aa0c9742525f69cec85dc375d7e1568d3e9363e98178a58503fdb9fa0a18937`.
- Saved audit report: 17,547 bytes, SHA256 `753ac7785df12236422bf0347ec6febc075936155a1fd085174fdecb38125940`, actual Git blob `a3822413f529949884dcf45c99f64aaa517d10f0`.

The graph archive is an explicit external dependency and is not duplicated here. Packaging fully rereads all 1,252 safe regular members and 43,045,185 payload bytes against the published manifest. Its 366 archived physical source files are distinct from the 360 declared graph inputs. Later additive host harness files receive no graph credit.

The unchanged 43-file tool identities also match the original B8 tool capsule. No B8 graph, topology, stack, native-test, or saved-execution credit is transferred to B9 R2.

## Capsule contents and restoration

The capsule preserves every frozen audit-root file, the exact approved driver, the 13 replacement/inverse-review records, complete read/import audit streams, before/after receipts, full decoder input/output, original saved CLI stdout/stderr, exact MCP tool responses, and all original durable files for preparation and saved execution. The manifest records each member's full size, SHA256, Git identity, mode, and original path. Readback compares complete bytes and modes after compression.

For independent restoration, first restore the published graph capsule at its recorded original paths, including its qualified-tools tree, then restore this capsule's audit files according to the manifest. Validate both manifests and modes. The driver binds exact absolute paths and fresh outputs; archived output directories must remain unchanged. A future reexecution would be a distinct authorized cohort.

## Limitations preserved

The fresh graph's two original decoder processes did not retain their complete raw decoder streams. This saved audit's full decoder stream belongs only to this new saved run and does not reconstruct or rewrite those historical streams. B9 R1 failed the unchanged stack budget and remains failed; this capsule concerns only the actual R2 graph.

The saved helper, graph, sources, tools, prior reports, and paused privileged branches were unchanged. This evidence does not promote the default kernel, full Linux syscall coverage, physical ownership, usercopy transfer, or guest behavior.
