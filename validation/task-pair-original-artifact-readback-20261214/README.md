# Original normal task-pair failure artifact readback

The read-only diagnostic at `12a8616bf76d5b78eb544b33ae4aceed7da47a2a` passed in [run 49415771482](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49415771482), job 152102771364. It verified the full original 73,990,385-byte ZIP against SHA256 `90fc4d30a5a0b4f18baa72f1f3ee2a54f88554678015222b95f64516d5072516`, inspected all 4,238 member headers, and read selected original attempt, QMP, serial and process logs. It compiled nothing and started no native subject or guest.

## Actual original observation

The original PC guest, case `p0-s0-e60`, reported:

```text
TR =0020 0000000000151000 00000067 00008900 DPL=0 TSS64-avl
```

Its raw response also has `HLT=1`; the serial log contains the unique normal completion marker. The original attempt and failure report establish exactly **one started guest**. Completed observed owner entries are zero; the number actually executed before the failed observation remains **unknown**. This is not a successful complete observation or a zero-guest run.

The original attempt has no `dumps` member. Its error is raised by `cpu_registers()` during the first register poll, before the preserved driver's stop and four physical-memory reads. This diagnostic does not claim an independent read of the original live GDT. A future successful run must still compare the entire actual GDT, including its busy TSS descriptor, and the remaining final memory and trace.

## Evidence identity and limits

`job.log` is the complete decoded diagnostic API log. `original-registers.txt` and `original-serial.log` are the exact strings decoded from the original-observation JSON records, preserving CRLF. The 2,052-byte register text matches SHA256 `e86499380dd3ce08511f18486f6a8ae62f335dc8591f201542c044d1196a699b`. Files named `*-from-original-log.json` are complete structured values recovered from the diagnostic output; their formatting is not presented as original member bytes.

The new [artifact 16820062503](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49415771482/artifacts/16820062503) is 71,592,404 bytes, SHA256 `4d7d36f9e4fe473cb9b413e3de794f75d27ae0c16bc73b9c0af29956f23008e5`. It retains the complete original ZIP, member inventory, selected raw members, diagnostic source snapshots and hashes. This Git evidence stores the complete log and selected decoded evidence; it does not duplicate either ZIP.

Both original failures remain preserved. No runtime qualification, full trace, descriptor-memory qualification, default wait4 support, resource reclamation or new guest execution follows from this read-only PASS.
