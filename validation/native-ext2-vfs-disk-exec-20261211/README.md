# Native disk ELF and VFS syscall qualification

**PASS for this bounded composition. Full Linux acceptance remains HOLD.**
Guest/Make/CI code is frozen at `bdc51ba0a5208da81ae62fb2673a00ab56b74f96`;
the metadata owner, host runner and corrected builder are in parent
`de6330d214397ab1e272fe4f89aad5f444081cdd`. Prior bridge sources remain unchanged.

The boot has no user program. After its three variants freeze, each actual
ext2 disk receives an independently generated `/bin/init`. HIA reads that ELF,
publishes admitted metadata, plans/fills pages, builds its initial stack and
enters the disk instructions. Those instructions use the native resident VFS
bridge through actual SYSCALL and full CPL3 return.

## Formal observations

| Observation | Count |
|---|---:|
| Metadata host calls | 24: 12 accepted, 6 ELF refusals, 6 reply-shape refusals |
| Host successful metadata bytes | 384 |
| Host complete guarded-root / guard-only bytes | 295,364 / 9,216 |
| Actual PC/Q35 guest boots | 8 |
| Positive boots, 1/4 KiB ext2 on both boards | 4 |
| Missing-second / bad-ELF refusals | 2 / 2 |
| Actual syscall / bridge / CPL3 return pairs | 88 / 88 / 88 |
| Observed native loader calls | 38 |
| Native user entries | 4 |
| Actual ELF bytes compared | 26,112 |
| VFS file bytes independently reconstructed | 12,772 |
| Complete context bytes | 2,707,200 |
| Canonical-state bytes, included in context | 1,804,800 |
| Full user/neighbor bytes | 1,146,880 |
| Initial/prepared/final executable-page bytes | 294,912 |
| Complete ELF-envelope capacity bytes | 524,608 |
| Full DMA bytes | 294,912 |
| Full snapshot / original disk bytes | 33,554,432 each |
| Native sector reads | 65,536 |
| Page-table entries independently checked | 24,576 |

The ordinary 32-object graph passes unchanged gate32 with 67 ABI records and
40 rel32 calls. Six separately bound objects bring total native count to 38,
with 1,130,290 text bytes. All twelve external CALL sites and every native
object/load byte bind in each of three ELF64/ELF32 boot variants.

The [independent review](independent-review.md) directly decodes ext2, ELF,
disk machine-code immediates and data, then reconstructs VFS state and all four
distinct execution results. It also checks the complete 24-call host trace,
raw root/guard bytes and allocation addresses. The
[structured record](independent-review.json) has no blocking mismatch.
All 185 distinct formal inputs match: 184 guest sources, 181 nested native
sources and 127 host sources, with the host runner the only host-only input.

## Retained raw evidence

| Package | Files | Uncompressed file bytes | Archive bytes |
|---|---:|---:|---:|
| Metadata host-r2 | 144 | 3,837,871 | 485,544 |
| Formal eight-boot guest | 2925 | 146,178,118 | 2,175,764 |
| Separate development iterations | 2958 | 104,792,552 | 2,440,060 |

The metadata host archive is one `metadata-host-evidence.tar.xz`. Guest and
iteration archives are each split into two ordered `.part-001`/`.part-002`
files at 2 MiB. Concatenate each pair in that order into a fresh destination,
verify its complete SHA256, then extract with `tar -xJf`. Corresponding package
and index JSON files bind every member, size, hash and mode. All members were
reread against original bytes before publication.

```text
metadata-host 321a8f02cfcad29bc2ad52faa3aa15292a5c37897eea4d0bf12dbd73bf170269
guest         10816d3950afc4bd57b4b7ca2d6397b3b25c0d9cd310ec2ac2b151524972ab99
iteration     cc57c9d54113933d9d6942980292ac6bf9179603a63e6baf6038de2b59648e7a
```

The original reports are copied unchanged as `metadata-host-report.json` and
`guest-report.json`. The formal guest archive contains all 2915 manifest
artifacts and ten otherwise-excluded reports/manifests. Archive paths describe
original campaign roots; report absolute paths describe the qualification host.
Use the retained indexes and archive-relative paths when replaying elsewhere.

Iteration evidence contains the first smoke refusal before any VM, corrected
PC smoke, both native build versions, earlier metadata host-r1, assembly
preflight and the source-freeze/optimization receipt. The original tool
traceback is retained as an explicitly labeled transcription. The corrected
verifier uses frozen object arrays for link order and identity sets for the
standalone dictionary, so sorted JSON no longer produces a false refusal.
Both file reload and sorted-JSON roundtrip pass. The HIA bytes did not change.
Development calls/boots contribute zero to the formal totals.

## Publication boundaries and limits

Missing-second-file refusal leaves fresh zero canonical state and executes no
ELF loader call. Bad magic is checked after a successful import: that state
remains, metadata reply/scratch are unchanged, and no plan/fill/stack/user entry
occurs. Neither refusal establishes whole-boot transactional rollback.

The native reply supplies entry, phoff, phentsize and phnum. Fixed two-segment
assembly placement proves the header-table range and derives AT_PHDR; it is not
a general native ELF mapping owner. Stack entry uses the native receipt. The
user program's final INT80 event only observes completion, without Linux exit
or execve semantics. Three complete executable pages and their changes are
compared, including the program's legitimate stack push.

The VFS still owns two private copies of at most 4096 file bytes and eagerly
stages a mapped user4096 page on every call. Only the outer bridge is dynamically
counted; its four internal phases have static native bindings. Physical guards
are not promoted to two virtual guard pages. Dynamic linking, process
replacement, faultable usercopy, scheduling, SMP, filesystem persistence,
per-read disk I/O and default kernel integration remain unqualified.

The [whole-project receipt](whole-project-closure.json) freezes code candidate
`bdc51ba…`: 1668 inputs, 326 HIA target sources and 40 non-HIA target sources.
All 17 gates, 347 source-family obligations and 422 syscall-table rows remain
pending, with no evidence-hash diagnostics. It uses the manifest at that code
commit before adding this capsule's references. The [summary](summary.json)
and new coverage references preserve every completion status.
