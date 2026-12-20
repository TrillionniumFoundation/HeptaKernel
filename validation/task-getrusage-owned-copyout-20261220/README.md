# Owned-page getrusage component evidence — 2026-12-20

This evidence qualifies an additive native HIA component with supplied accounting
and the existing owned-page transport. Full Linux acceptance remains **HOLD**.
Default syscall routing, authenticated live accounting, integrated runtime stack,
actual production memory transfer and guest behavior remain unqualified.

## Component and preserved providers

`native_task_getrusage_owned_copyout(readbuf288 request, readbuf65600 owners,
mutbuf4640 work) -> u64` takes six machine argument words. It composes the
unchanged values-step, rusage, owned-page planner, ownership checker and raw
privileged transfer. It stages all 144 output bytes and retains the existing
complete/partial-prefix status policy. Request/owner backing, physical
nonaliasing, alignment and original terminal preconditions remain required.

The production build contains six objects, compiled in six identical pairs
(12 source compilations). All six object byte streams, including the named
privileged terminal, are identical between the failed native r1 and native r2.
The unchanged ordinary gate admits four objects/eight records/six exports/two
relocations at capacity24. The caller has four separate User-view records and
three relocations. No unified mixed-profile native-gate qualification is claimed.

## Separate stack scope

The original 65,536-byte standalone result remains **HOLD**. Native r1 failed
at 72,880 required bytes; a minimal three-root planner forwarding diagnostic
required 67,504 bytes. Both are retained without relabeling them PASS.

The separate profile `heptakernel.owned-syscall-transport-component-stack.v1`
binds the exact existing `syscall_stack: .skip 262144` source declaration in
`arch/x86_64/disk_init_boot.S` and the unchanged
`compatibility/disk-init-boot-stack-abi.json` policy. Its rule remains
`3 * (reachable stack bytes + 8) + 4096`. The component graph requires 72,880
bytes against that source-declared 262,144-byte reservation. This is component
capacity feasibility only; the actual runtime image, syscall caller, nesting,
stack ownership and integrated runtime capacity are not qualified.

## Execution records

| Record | Outcome | Subject entry accounting |
|---|---|---|
| Native r1 | Retained standalone-stack FAIL | 0 |
| Minimal forwarding probe | Retained diagnostic | 0 |
| Native r2 | COMPILED and statically verified | 0 |
| Host r1 | Retained ENOSPC FAIL | 125 attempts, 125 returns, 124 journal-verified |
| Host r2 | PASS, 127 cases | 129 attempts, returns and verified entries |
| Separate saved replay | PASS_SAVED_READBACK | 0 added entries |
| Archive/recompression readback | PASS | 0 added entries |

Host r2 has 116 ordinary entries with the original planner and 13 controlled
planner entries. There are 82 ordinary terminal-double native entries. Return
counts are 32 success, 26 EFAULT, 31 EINVAL and 40 EIO. It performs 258 frozen
source-manifest checks and 258 complete loaded-text checks, comparing 9,027,297
payload bytes and 9,607,281 complete allocation bytes.

Cumulative interrupted-plus-successful history is 254 native subject returns
and 253 journal-verified entries; only the fresh 129-entry campaign is a complete
PASS. Failed host r1 has 374 journal events and 124 complete observations. Its
counter file lags one return because ENOSPC interrupted that flush; the journal
and final FAIL receipt establish the 125 returns.

Real privileged-terminal calls, actual user bytes copied, guest executions,
host Linux-reference calls and new entries from saved replay/recompression are
all zero. The host libraries use explicit ordinary HIA doubles. The production
privileged library was never loaded for host execution.

## Publication files and exact archive relationship

- `evidence.tar.xz`: 2032148 bytes; SHA-256
  `f7bac9eb2fad3d111e7aa02bf9b0cac4b34729ee28ff81c1b74befec9ca5944b`.
- Original gzip remains unchanged: 10790116 bytes; SHA-256
  `394eaa3b0498d649ed3b067c90d6fe81dcf0e5699ec0ee577924762078bdfeaf`.
- Both decompress to the exact same 68126720-byte tar stream, SHA-256
  `7cf87f6b9a1593fd2400359bc1eddba7881b6fd61fc78fa7fa6f37f8773ab34d`. Recompression does not reconstruct tar headers.
- `manifest.json` is byte-identical to the original embedded manifest, SHA-256
  `35aa7866a940e0511117575e8210b68afc6bb082461830872cdb4384e6177ab1`.
- `completion.json` and `saved-readback.json` are unchanged copies of the
  completed component and separate replay receipts.
- `archive-receipt.json` binds the new xz bytes, original gzip, exact tar stream,
  member readback and current source verification.

Every one of the 1,897 tar members was read back. The archive has 1,896 payload
files totaling 64,275,533 bytes plus the embedded manifest. It retains failed
native r1, forwarding probe, scope transition, ENOSPC host r1, successful
native/host r2, 175 frozen repository inputs and 550 compiler-validation files.
Member contents, names, modes and the embedded manifest are preserved.

Saved replay binds original absolute paths. Restore those paths in a separate
matching Linux environment; portable path rewriting is not qualified. Matching
trusted Python standard-library/ctypes and binutils behavior remains required.
Host tool identities are recorded; their binaries are not packed. Retained
compiler-validation material supports replay and a fresh component build; it is
not a claim of complete fresh compiler-bootstrap provenance.

## Frozen implementation identities

All 175 native source-input identities were checked before and after
recompression. None of the frozen implementation files was edited.

| Repository file | Bytes | SHA-256 |
|---|---:|---|
| `tools/author_task_getrusage_owned_copyout.py` | 13521 | `f42c1ce39764ba386a2e7b87f9f0cbdc1253fbe5ebe5c987fed796d2855d14f1` |
| `src/task_getrusage_owned_copyout.hepta` | 9159 | `e6e9642a4cef9b48d321321bf2aa31dfffdfeb22ae4ffeb3778c7b74f7b8034a` |
| `compatibility/task-getrusage-owned-copyout-abi.json` | 9686 | `574ceebfa036a40ec893e1bb7269360a25d8ba1b670a532747c3bcfd936af0e9` |
| `docs/native-task-getrusage-owned-copyout.md` | 5280 | `cc4d7fb1818bd68343645876825e1de61069c390b07c694b32f745fc72b12567` |
| `tests/task_getrusage_owned_copyout_build_support.py` | 29110 | `48a8d978b4dde0b493fd974b2b45fc42f2376e28f68da78cbb177a2a36e50487` |
| `tests/test_task_getrusage_owned_copyout.py` | 33080 | `cace7e8682d923582303d72c000b114b3890fda665cda195d866ba2a39b96562` |
