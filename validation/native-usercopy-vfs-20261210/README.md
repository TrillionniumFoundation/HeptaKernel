# Native user-copy and VFS composition evidence

This capsule records the independently reviewed final2 campaign on parent `becd1021931f3c9155107b5b9958d2860c6595ff`. It uses the unchanged published copy compiler and six ordinary VFS providers.

| Check | Result |
| --- | --- |
| Deterministic cases / PC-Q35 executions | 26 / 52 PASS |
| Actual native copy / commit calls | 38 / 38 |
| Recovered supervisor page faults | 22 |
| Complete root bytes compared per execution | 21,448 |
| Ordinary objects / ABI records / relocations | 6 / 11 / 5 |
| Exact source / tool identities reread | 163 / 13 |
| Campaign artifacts reread | 1,317 |
| Archive members independently reread | 1,429 |
| Native syscall coordinator | Not qualified; assembly sequences calls |
| General process-owned user memory | Not qualified |
| Whole-system gates / complete syscall obligations closed | 0 / 0 |
| Full Linux acceptance | HOLD |

The final driver binds all four initial roots in both ELF64 and ELF32, checks physical alignment and text/data separation, and repeats bindings around execution. Earlier final1 evidence lacks these added receipts and is not the published campaign.

`evidence.tar.xz` contains the complete final campaign and Core/views/subviews compiler directories. `artifact-manifest.json` records every member size and SHA-256; `summary.json` records scope, counts, compiler identities and source inputs. The published transport compiler is retained in [the preceding capsule](../native-usercopy-20261210/README.md).

Archive SHA-256: `a24f1a75bedaafc0b80397a73adc11674d3b360fbe89fe18b445738fa2cc7a09`. Archive size: 1,171,432 bytes.

The [transport CI run](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48695089108) succeeded for parent `becd102`. Composition CI had not yet been observed when this capsule was created. Local execution and remote CI are recorded separately.

See [contract and reproduction](../../docs/native-usercopy-vfs.md). Fixed-window, exclusive resident ownership and the transport's single-BSP restrictions remain required. These component results do not establish full Linux syscall or kernel completion.
