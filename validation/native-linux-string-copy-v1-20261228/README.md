# Native Linux string-copy execution evidence

The selected recovered campaign contains 16,083 ordinary HIA calls, 8,569
independent exact Linux C comparisons, 850 protected mapping calls, and 32
inaccessible-pointer shape/no-access calls. Four separately compiled
incorrect implementations are each called once and detected. Maximum stack
requirement is 13,840 / 65,536 bytes. All twenty replay controls pass.

`receipt.json` identifies the original selected report and replay logs.
`evidence.tar.xz` retains the full campaign directory, original HIA objects,
complete ordinary/C/protected observations, exact wrong-implementation
sources and observations, source snapshots, original Core/Disjoint compiler
qualification inputs, imported project helpers and direct host tool files.
Paths preserve their original absolute positions beneath `fs/`. The archive
is an original-evidence capsule; it does not relocate paths in saved reports
or package an entire host operating system. Fresh execution uses the normal
Make commands in `docs/native-linux-string-copy-v1.md`.

Earlier `/tmp` probes and campaigns were lost during an execution-service
reset before durable publication. Their raw evidence is unavailable and is
not reconstructed here. Only the fresh recovered campaign is selected.

Verify the complete member set, sizes, modes and digests without extraction:

```sh
python3 -I -S -B validation/native-linux-string-copy-v1-20261228/verify_capsule.py
```

The verifier, README, receipt and manifest remain outside the compressed
payload to avoid self-referential digests. Archive readback and saved replay
add no subject execution credit. This batch qualifies ordinary components;
guest execution and default-kernel adoption remain separate. Full Linux
acceptance remains `HOLD`.
