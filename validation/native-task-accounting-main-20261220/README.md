# Fresh accounting execution on the main candidate

Source commit `0bf8c766df5974bebd556a43f0a16ec6574433c7`, tree
`2f4930a13347b409b4408f81cd345734ded8742c`, completed all original source,
preparation, fresh native build, native verification, guarded host and saved
verification stages on `ai395`. The successful durable job is
`1a2926a97e8-774e-bbb8`; its terminal status is exit 0 with complete durable
output, no timeout and no stderr. Execution ran from 07:46:40 to 07:53:22 UTC
on 2026-12-20. All 21 recorded commands exited zero.

| Component | Fresh entries | Required standalone stack | Fixed capacity |
| --- | ---: | ---: | ---: |
| CPU-time values | 323 | 17,152 bytes | 65,536 bytes |
| Adjusted resource snapshot | 209 | 23,488 bytes | 65,536 bytes |
| Resource values | 142 | 17,248 bytes | 65,536 bytes |

The 674 entries are additional to the separately retained historical 532-entry
campaign. Each component completed its original independent saved-observation
verification. Saving, transporting and verifying this archive adds zero calls.
The original three-times-capacity calculation and 4,096-byte reserve are unchanged.
Each native build also retained all 27 original arithmetic decoder controls
(five accepted and 22 rejected); those controls execute no fixture machine code.

## Complete evidence and independent verification

Run from any working directory:

```sh
python3 -I -S -B validation/native-task-accounting-main-20261220/verify_archive.py
```

The verifier reads all 1,271 files and 124 directories in the complete archive,
checks every original manifest entry, all 97 source inputs against their saved
Git blob and SHA-256 identities, the eight producer inputs, final source and
producer rereads, three full host counters and three saved verification results.
It executes no compiler, native subject or guest. `local-verification.json`
records its result. `root-terminal-review.json` is a separate review of the
original terminal report and entire downloaded archive.

`archive-manifest.json` is the original complete inventory: 1,270 payload files,
plus the manifest itself. `records/` contains unchanged convenient copies of the
original reports, source and producer identities, driver and saved verification
receipts. The archive also contains every command/log, all original native
objects, source files, compiler copies, observation journals and guarded roots.
No original archive member was omitted.

The original 6,091,678-byte gzip remains unchanged on the operator host. To reduce
transport overhead its exact decompressed TAR bytes were recompressed as xz;
all 1,271 members were compared before transfer. The complete xz is 1,068,440
bytes and decompresses to the same 37,427,200-byte TAR. The recompression job
`1a29276931d-774e-bc22` exited zero and executed no subject.

| Content | SHA-256 |
| --- | --- |
| Original gzip | `57e8e82929217bb7317f8b6b571b19384a35683f2e38f78401a18462931e35c3` |
| Complete xz | `80ae9c14a3ef4207ea635028113cd3b092ece1acb879f0112faab3ba92976b42` |
| Identical TAR | `233cd1634e7320125fed4fb5c24947f09b655eab47ca47b0ca10ca847a27d23f` |
| Original terminal report | `090b0e4f52c53a39b55b400d3a961051d764dd3623b62bcef634e428800d84ee` |

The first attempt, job `1a29262981e-774e-bb60`, failed at checkout after a GitHub
transport reset. Its complete 22-file archive remains embedded as
`original-checkout-failure-r1.tar.gz`; it performed zero subject calls. The fresh
successful checkout used only the old repository's immutable Git object store
as a read-only alternate, then checked every source file against the selected
commit. It did not copy source from the donor working tree. No new compiler
bootstrap was performed; original qualified Core and Disjoint producers were
validated before use and reread unchanged after all campaigns.

## Qualification boundary

This is fresh execution qualification for the standalone accounting components.
The original default boot/runtime sources and syscall routes are unchanged.
Real scheduler sampling, task/group authority and locking, `getrusage`/`wait4`
dispatch, user-memory copyout and guest integration require their own complete
runtime evidence. Actual `getrusage` and `wait4` calls, guest executions and real
scheduler samples in this campaign are all zero. Full Linux acceptance remains
**HOLD**.
