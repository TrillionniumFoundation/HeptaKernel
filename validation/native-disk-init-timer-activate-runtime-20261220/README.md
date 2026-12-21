# Default HIA timer activation: native99 qualification

This directory records the **fresh99-r3** qualification of the default timer activation coordinator. The bootstrap calls the existing HIA `native_disk_init_timer_activate` entry; its count and status publications now belong to HIA.

The frozen runtime retains all 98 prior objects in their original order and appends one caller. The original timer provider is linked once and compared in full. Ordinary graphs are unchanged. The new 672-byte `.hia.tabi` contract and the existing 2,656-byte bootcall metadata are bound to both ELF classes. The 25 assembly call sites include the exact 33-byte argument sequence, 5-byte call, 9-byte full-64-bit status guard and 25-byte success continuation.

## Actual results

| Check | Result |
|---|---:|
| Fresh build and independent saved readback | PASS |
| New binding refusals | 308: 93 timercall + 215 custody/transport/physical |
| Original seven checks | 468 refusals |
| Normal media | 12 boots, 308 SYSCALLs and 308 returns |
| Read-only media | 12 boots, 308 SYSCALLs and 308 returns |
| Timer two-boundary observations | 4 boots, 308 SYSCALLs and 308 returns |
| Timer hardware observations | 760 CPL3 IRQs; 34 additional idle IRQs |
| Timer evidence corruption controls | 32 |
| Total | 28 boots, 924 SYSCALLs, 924 returns |

All seven durable jobs exited zero with complete logs. The runtime has 13 compiler identities: 12 at the top level and the retained IRQ compiler. Core has a binary identity; directory qualification records exclude core.

## Unchanged stack gates

| Proof | Maximum bytes | Required bytes | Capacity |
|---|---:|---:|---:|
| Boot | 20,320 | 65,056 | 65,536 |
| First fault | 3,984 | 16,048 | 16,384 |
| SYSCALL exit | 55,984 | 172,048 | 262,144 |
| Normal callback completion | 55,984 | 172,048 | 262,144 |

Each policy retains its three-times bound plus 4,096-byte reserve. The latter two proofs concern the shared syscall stack. No capacity was increased.

## Records

[summary.json](summary.json) gives the exact report identities and totals. [source-manifest.json](source-manifest.json) lists all 51 source changes against published commit `a4f36d56ed2adb17bedf5a9db3c01ce45327be16`. The compressed runtime source freeze binds all 529 inputs. The XZ files contain complete JSON build, execution, binding and guest reports; each was decompressed and compared after writing. [delivery-manifest.json](delivery-manifest.json) records their sizes, SHA256 and Git blob identities.

[ci-compatibility/](ci-compatibility/) contains the independently executed actual-R3 CI compatibility evidence: 23 old guards rejected and 23 new guards passed, the current 13-compiler and historical 12-compiler branches, nine inline runtime prefixes and the shared qualifier prefix. The 18 campaign-field and 11 receipt-field projections are identified separately; complete GitHub workflows were not executed.

[Failure history](failure-history.json) retains the earlier verifier/checker failures and the diagnostic-only run. R2 sources remain preserved. R3 recompilation and every final check use the R3 source freeze; the final ELF32 and ELF64 bytes also equal R2's bytes.

The measured scope is the existing fixed one-BSP disk-init runtime under qualified QEMU 10.0.13. Full Linux acceptance remains HOLD; scheduler, SMP, nested NMI/FPU and physical-hardware qualification remain outside this record. Complete binary and backing-dump artifacts remain at the recorded host paths and are archived separately from this bounded report package.
