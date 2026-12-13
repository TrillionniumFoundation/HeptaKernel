# Bounded owned preadv/pwritev checkpoint

This checkpoint qualifies owned-page vector arrays and payloads for x86-64
`preadv` (295) and `pwritev` (296) in the fixed disk-init runtime. The complete
1,024-entry importer and stable private table are retained from readv/writev.
Existing positional owners admit, stage and commit file effects. They retain
explicit R10 offsets, negative-offset error priority, append ordering and
unchanged shared OFD cursors. R8 is preserved but ignored when constructing
the x86-64 position.

The profile remains two resident files of at most 4,096 bytes each, eight
FD/OFD slots, one process on one BSP and stable mappings throughout a call.
Non-append writes beyond resident capacity can return ENOSPC. General file
systems, fault recovery, scheduling, SMP and full Linux acceptance remain HOLD.

All 40 PC/Q35 boots use one 77-object ELF32 image, SHA-256
`2fdafd8c2cb08a1085c8e1104dfcd097d7c07410d77fdde5135820d7e5288159`. They complete 1,234 actual SYSCALL entries and
1,234 returns. The mandatory synchronous boot-stack proof passes with a
20,032-byte bound, 64,192-byte required capacity and 65,536-byte reservation.
The final kernel end is `0x3dc000`, leaving 143,360 bytes before DMA storage.
The context stays at 106,496 bytes, including its original 81,920-byte VM
prefix. Only the frame native object changes from reviewed parent bad35e5;
the other 76 objects retain all 2,156,648 bytes.

| Guest campaign | Boots | Syscalls / returns |
| --- | ---: | ---: |
| piov-guests | 8 | 224 / 224 |
| iovec-guests | 8 | 224 / 224 |
| rw-guests | 4 | 116 / 116 |
| pio-guests | 4 | 150 / 150 |
| fstat-guests | 4 | 140 / 140 |
| stat-guests | 4 | 146 / 146 |
| path-guests | 4 | 122 / 122 |
| open-guests | 4 | 112 / 112 |
| Total | 40 | 1,234 / 1,234 |

The eight new boots contain 64 preadv and 40 pwritev calls, 24 actual lseek
CUR observations, and eight negative-offset priority calls. Complete user
and anonymous pages, canonical file state, allocator/page-table publication,
return-register records and all 24,576 vector scratch bytes are compared in
every new boot. The positional programs cover full 1,024-item capture,
unaligned five-page tables, noncontiguous backing, read-only tables,
table/output aliases, legacy and owned buffers, full-width positions, ignored
R8, sparse faults, append and partial prefixes. QMP reads and stops the guest;
it does not write live memory or registers. Per-call kernel state is not
captured. Shared cursor claims are supported by actual lseek records and full
final canonical-state comparison, alongside per-case native graph comparisons.

The new suite imports 279,890 table bytes and transfers 9,282 payload bytes.
Its records distinguish 289,068 bytes in 202 owned-terminal transfers from
104 bytes in six legacy direct copies; the totals are not exclusively
privileged transfers. There are 12 complete 1,024-item imports, 22
noncontiguous import transfers, eight noncontiguous payload transfers, six
positive partial results and two sparse zero-prefix effects.

Five native campaigns pass 1,666 entries: 387 positioned-vector cases using
the real caller, six scalar objects and four positional objects; 325 retained
sequential-vector cases; 270 owned-open cases; 582 retained caller-ordering
cases; and 102 pathname cases. The new 387 cases preserve every byte of the
768-byte descriptor/OFD graph. Memory doubles are used for host ownership and
copy terminals; actual privileged execution is qualified separately by guests.

`report.json` binds the 18 source, ABI, test, workflow and contract files to
reviewed parent `bad35e5b4c4edd9b95ba25c509eb23291392d9db`. Original campaign reports retain
the exact native objects, compiler/source snapshots, images, proofs, commands,
ordinary user programs, complete disks, memory dumps and observer output.
The implementation contract is documentation added after the 17 code/test
files were frozen; each execution retains its original freeze identity.

Two execution interruptions are retained transparently in the auxiliary
records. An initial new-guest observer used a prepare-only sample length in
one assertion; the assertion was removed so both independent oracles derive
the result from actual fixture bytes. All eight new guests then ran again on
the unchanged canonical image. A completed scalar PIO run could not finish
its archive because of ENOSPC; the identical four-boot suite was rerun with
complete observation and a persisted zero exit code. Neither earlier attempt
is counted as release qualification. Their original records remain under
`diagnostics/` in the archive. No native build recovery was needed.

The full originals contain 17,064 files and
985,994,171 uncompressed bytes. Every member was read back and
checked against `original-file-index.json.gz`. Absolute paths record execution
provenance; the index maps them to portable members. Locked compiler and QEMU
binaries remain external prerequisites with recorded exact identities.

Concatenate the 20 zero-padded `originals.tar.xz.part-*` files in
filename order. The 40,135,376-byte archive must have
SHA-256 `7a2498b806a1968a084e87c677eb33eeee7bb3d1646d3cec7b69a8688facfa4f`. Every part and the complete ordered
concatenation were independently checked.

See [the implementation contract](../../docs/native-disk-init-owned-piov.md)
for error order, position semantics, retained bounds and reproduction targets.
Independent Linux reference controls, published separately, preserve their own
kernel identity. They do not extend this resident profile into general Linux
compatibility.
