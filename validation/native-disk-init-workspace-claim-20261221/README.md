# Physical workspace claim: complete saved evidence

This capsule records the explicit four-object HIA component and 103-object
disk-init experiment. The default profile remains unchanged and full Linux
acceptance remains HOLD.

The final campaign is native-r2, host-r1, runtime-r3, guest-r3 and replay-r2.
Earlier native/runtime/guest directories retain their original failed reports
and every input/output file that each attempt produced. Their successful partial calls are not added to the final
campaign's counts.

Final execution counts:

- 18 component subject compiles and 4 native gates.
- 145 normal host returns in the original four-object graph.
- 2 private child SIGSEGV interruption probes in that graph.
- 6 separately substituted-provider status controls, using 2 further compiles
  and 1 further native gate.
- 4 PC/Q35 boots of the original 103-object candidate image.
- 4 PC/Q35 boots of two explicit initialized-data ELF variants.
- 308 original user syscalls across the 4 positive boots.

The final guest observer compares 8,388,608 payload bytes, 65,536 guard bytes
and 197,120 control bytes. The saved replay additionally rechecks all 153 host
root traces, totaling 333,417,600 before/after root bytes. It starts no new guest
and executes no native subject function. Original host allocation guard
assertions remain execution evidence; their raw allocation bytes are not in
the host trace. Guest guard bytes are saved and independently replayed.

Archive layout:

- `evidence/`: complete output trees for all ten retained attempts.
- `source/`: the eight new implementation, ABI, test and documentation files.
- `baseline/`: the exact predecessor report, both original ELF files and all
  101 original native objects; these are reused inputs, not new executions.
- `provenance/`: source identities for the QEMU loader diagnosis.
- `execution-receipts.json`: authoritative job terminal states.
- `inventory.json`: every archived regular file, length, mode and SHA256.

Tar entry metadata are deterministic (mtime/uid/gid zero); file contents are
unaltered. The archive is XZ-compressed without a timestamp. All archived bytes
are independently read back against the inventory after compression.

The full original 101-object predecessor tree and exact compiler/QEMU runtimes
are external pinned dependencies. Their historical nested build tree and
compiler binaries are not repackaged. The capsule contains all new execution
outputs and the original objects actually linked, but does not claim to be a
standalone replacement for that complete qualified predecessor environment.
Saved receipts retain their exact qualified absolute paths; unpacking alone
does not rebase them.

Use the command examples in `source/docs/native-disk-init-workspace-claim.md`
and the captured argv arrays. The final saved replay runs
`tests/replay_disk_init_workspace_claim.py` with guest-r3/report.json,
host-r1/report.json and a new output report. It verifies the external original
dependencies as well as this workstream's saved files.

No new code is installed in the default runtime. Physical mapping activation,
exclusive task leases, ownership transfer/release, SMP and fault recovery are
not qualified by this capsule.

## Reassemble the published archive

The complete XZ bytes are published as two parts because of the connector
request-size limit. Concatenate the parts in this order; identity.json binds
each part and the resulting complete archive. This changes only transport.

    cat complete-evidence.tar.xz.part-000 complete-evidence.tar.xz.part-001 > complete-evidence.tar.xz

The expected complete archive SHA256 is
3036585b7729dc2b0b7d0906c493c2f260623faa0488fb39e3de1961e4ca44f7.
