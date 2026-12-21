# Isolated native workspace activation — fixed-QEMU R3 PASS

The primary result is the unchanged HIA production object's real PC/Q35 R3
campaign. This qualifies the isolated physical terminal. It does not promote
the default runtime or close task lease, RAM ownership, ordinary producer
integration, allocation/zero/retain, SMP, or mid-install rollback qualification.
See the [complete contract](../../docs/native-default-task-workspace-activation.md).

| R3 result | Observation |
| --- | ---: |
| Production guest boots | 52 |
| Production terminal calls | 54 |
| Successful mapping guests, each writing/reading all 1 MiB | 14 |
| Refused production calls | 40 |
| Exact guard/NX/CPL3 hardware-fault guests | 8 |
| Separate deletion-control boots, all detected | 4 |
| Native compiler invocations | 6 |
| Native stack bound / reserved budget / capacity | 4,792 / 18,496 / 65,536 bytes |

The R3 compiler object is 11,304 bytes, SHA-256
`0228822566a073e5ecf28f139bf15b49504602404d36233b26c8d075d141d39b`.
All 16 HIA functions and the export wrapper have complete native stack proofs.
Every guest binds the complete native text and its actual E8 `f0` call.

## Preserved evidence

`workspace-activation-evidence.tar.xz` contains 1,374 regular members with
4,395,168 payload bytes. It is 116,792 bytes, SHA-256
`9ccef4590823607684d52536351c0fb16b44c6e0e81e6ab503d905a4ef915389`.
`archive-manifest.json` enumerates every member other than its identical
`MANIFEST.json` copy. Remote archive readback and local transfer readback
individually checked every member. `archive-readback.json` records the local
result and immutable transfer version.

The archive preserves the first two compile failures (both exit 2, empty
stdout/stderr), opcode/function diagnostics, R2's 48-production/4-control
**system-QEMU** run, and R3's 52-production/4-control **fixed-QEMU** run. It
includes their complete native objects, guest ELF32/ELF64 images, source
snapshots, command receipts and stdout/stderr. Tool binaries themselves remain
external, with exact identities recorded; the fixed QEMU runtime's unchanged
wrapper checked its full captured runtime manifest on every execution.

`report.json` is an exact copy of R3's primary report, SHA-256
`de934eec135d9ada32e9e7859c6ec0d9cc686e7bdcec82dbb81196a92dd648d8`.
`saved-replay.json` records a later full artifact/ELF/stack replay over 670 R3
files. That replay performed **zero new guest executions**. It must not be
added to the boot or terminal-call totals.

`replay-v2/receipt.json` records the later strengthened full replay: each saved
command must use the recorded qualified wrapper and its own case's exact
`-kernel` image path. All 670 R3 artifacts and the complete native stack passed
again, with zero new guests. The accompanying four tests accept the original
saved commands and reject another kernel with the same output marker, another
executable with the same marker, and a duplicate `-kernel` flag. Their complete
stdout/stderr and commands are retained under `replay-v2/`, with independent
transfer hashes in `replay-v2/readback.json`. The original archive and first
replay are preserved unchanged; `verify_saved.py` separately pins this stronger
replayer revision.

## Verify the retained result

From the repository root, verify the archive, every member, and current source
identities without requiring the historical decoder:

```sh
python3 -B validation/default-task-workspace-activation-20261221/verify_saved.py --archive-only
```

For full saved ELF/call/stack replay, omit `--archive-only`. Supply `--objdump`
when the recorded decoder is not the default executable. Its SHA-256 must be
`3df41b6f5929f1f3ae1d932ef6bffbde1333451808263bdccf2d6c43a14d5bd5`.
The verifier uses a temporary extraction directory, reports `stack_replayed`
explicitly, and always reports zero new guest executions. An optional new
`--output` path saves the replay receipt.

Fresh native/guest qualification uses
`tests/test_guest_workspace_activation.py`; the contract provides its command.
The first attempted compilation and both successful campaigns remain distinct
historical observations, with no failed run overwritten or relabeled.
