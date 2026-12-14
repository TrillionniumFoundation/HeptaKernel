# Native transport for an authenticated owned-page copy plan

`native_disk_init_usercopy` consumes the ordinary planner's admitted plan and
copies its permitted prefix through selected pages' supervisor identity aliases.
It supports the six initial process pages and the current anonymous window,
including virtually adjacent pages with nonadjacent physical frames. It uses
existing native HIA scalar memory operations and the locked kernel compiler.

The retained 2026-12-12 standalone PC/Q35 campaign passed **64 guest entries**:
16 successful terminal invocations, 46 expected contract refusals and two
intentionally corrupted observer controls. Those counts describe its archived
source profile. Whole-system Linux acceptance remains **HOLD**.
Default syscall composition has separate evidence in
`docs/native-disk-init-usercopy-frame.md`.

## Components and calling contract

| File | Responsibility |
| --- | --- |
| `src/disk_init_usercopy_transfer.hepta` | Selected mapping admission and physical byte transport |
| `tools/author_disk_init_usercopy_transfer.py` | Reproducible HIA/ABI authoring; no machine-code emission |
| `compatibility/disk-init-usercopy-transfer-abi.json` | Exact byte layouts, statuses and caller preconditions |
| `tests/disk_init_usercopy_transfer_build_support.py` | Source binding, two native compiles, public symbol rename, sealed readback |
| `tests/test_disk_init_usercopy_transfer.py` | Ordinary planner admission, independent byte oracle, real guest controls |
| `tests/fixtures/disk_init_usercopy_transfer.S` | Test-only mode entry, root initialization and observations |

```text
native_disk_init_usercopy(plan: readbuf, owners: readbuf, stage: mutbuf) -> u64
effects(privilege, read, write, trap)
```

The exact root extents are **192 / 65600 / 4096 bytes** and alignments are
**8 / 4096 / 4 bytes**. The native ABI is six u64 pointer/length words. The raw
object exports `f0` under `hepta.hia.program.kernel-tlb.v1`; its named object
changes only the public ELF symbol. It has no external imports and its effect
mask is 30. A separately qualified caller owns borrowed-view lifetimes.
Standalone qualification does not label privileged code as ordinary or claim
a general mixed-profile linker gate.

The caller must first run the complete unchanged ordinary planner over the
same owner snapshot and preserve its complete result. The terminal repeats
selected ownership/live-mapping checks, not the planner's complete PMM graph
validation. Execution is exclusive on one BSP with IF/DF clear, resident code,
stack and roots, no red-zone dependence, no concurrent owner/mapping mutation,
and no nesting, preemption or NMI work.

## Admission before any data store

Flags and mode are checked before operand metadata. All three roots must be
mutually disjoint, lie in `[0x100000,0x5df000)`, fit the declared image, and be
disjoint from the original six-page paging slab. The declared owner base must
equal the actual argument.

The plan has a 64-byte header and up to two 64-byte records. Admission checks
magic/version, direction, count at most 4096, prefix at most count, contiguous
segment geometry, distinct physical pages, and every unused record byte. Zero
count retains any address and requires an empty plan. Positive count must
begin in the initial or anonymous envelope.

Plan generation must equal publication generation at owner offset 272 and book
generation at offset 8208. The selected table at offset 280 must equal
`(generation - 1) & 1`. Configuration, relative roots, actual CR3 and required
page-table parents must agree. Each selected record also checks its virtual
page, owner kind/index, aligned frame in `[0xc01000,0x4000000)`, selected initial
claim or anonymous book, expected flags, actual current PTE and supervisor
identity leaf.

Code permits reads; initial stack/data permit both directions. Anonymous pages
are NX and require P/U, plus RW for copies to user. Expected plan PTEs contain
no A/D bits; actual leaves ignore only A/D (`0x60`), and parents ignore only A
(`0x20`). The exact writable supervisor 2 MiB identity leaf is checked for every
selected frame, kernel root and the original paging slab.

**Both records are checked before the first data store.** Generation is read
again immediately before copying. Encoded refusals preserve complete plan,
owner, stage and user-page bytes. Mutation after admission is outside the
exclusive stable-snapshot contract; there is no concurrent publication or
fault-recovery mechanism here.

| Full-width u64 result | Meaning |
| --- | --- |
| 0..4096 | Exactly the plan's permitted prefix was copied |
| -22 | Root geometry or plan structure failed admission |
| -5 | Mode, owner/generation/configuration or actual mapping mismatch |
| -16 | IF or DF set; this check precedes shape admission |

The literal kernel-range check and the caller's declared image extent are
separate admission stages. The expanded profile permits a root ending exactly
at `0x5df000`. The regression pins these public limits independently and checks
that its build contract still advertises the same interval before execution.
It retains the former `0x3feffc` stage input as a declared-image refusal (`-5`),
adds the last literal-fitting stage base `0x5de000` (also `-5`, because the
fixture image ends at `0x358000`), and rejects the next aligned base `0x5de004`
as invalid geometry (`-22`). All three cases still require complete root and
physical-page preservation. This separates the two rejection stages without
changing the production address range or relaxing expected statuses.

There is no additional recoverable short-copy result after admission. The
runtime caller requires the nonnegative result to equal the planned prefix;
partial transfers arise from the ordinary plan.

## Byte transport and limits

Direction 0 copies selected physical bytes into the staging prefix; direction 1
copies that prefix into physical pages. Existing `x86.mmio.read32` extracts a
byte from its containing aligned word. A masked read-modify-write with
`x86.mmio.write32` replaces the destination byte.

Every surrounding byte's **value** is preserved, but its containing word can
be touched outside the requested byte span. These accesses remain within a
complete owned page or staging root; this is not a no-touch guarantee. There
are no page-table stores, CR3 writes, remappings, allocations, new intrinsics
or page-fault recovery. Physical alias access does not synthesize user-PTE A/D
history. A zero-prefix plan never reaches user/stage data operations after
structural admission, although metadata and required mappings are checked.

## Finite guest evidence

Each original fixture starts from valid ordinary owners. The closed native
planner/ownership graph is admitted by the existing ordinary gate and invoked
on guarded host arrays. Every plan byte is compared with an independent
interval model before entering the guest. Only then do refusal fixtures alter
one contract field. Privileged native code is never executed on the host.

The archived campaign's 32 fixtures ran once on PC and once on Q35. The current
regression defines 34 fixtures, hence 68 entries when both machines are
requested, including the distinct literal-limit and declared-image controls
above. Those additional entries require a fresh execution report; the retained
counts below are historical. Successful cases include both
directions across nonadjacent physical frames, initial data across a boundary,
code reads ending at a hole, a seven-byte prefix before a read-only page,
positive zero-prefix and zero-count/noncanonical cases, and A/D-only history.
Refusals cover generation/parity, unused records, direction/count/segments,
expected A/D, selected claim/book/PTE, actual CR3/parent/identity mappings,
stage extent/alignment/alias/range, owner extent and IF/DF ordering.

The second-segment PTE/book controls preserve the complete first destination
page as well as the second. Observations include complete guarded plan, owner
and stage roots, the entire original paging slab, and complete guarded physical
pages for all initial/anonymous owners in the fixture. Page-table comparison
allows only hardware setting A on known present parents or A/D on known leaves;
every other bit is exact. RSP, CR3 and all six SysV callee saves are compared.

| Observation | Count |
| --- | ---: |
| Genuine ordinary planner entries | 32 |
| Actual guest terminal entries | 64 |
| Successful unmodified guest cases | 16 |
| Expected unmodified guest refusals | 46 |
| Deliberate guest observer corruptions detected | 2 |
| Offline observation corruptions detected | 496 |
| Complete before/after root bytes compared in unmodified cases | 16,130,304 |

The negative guest control calls the unchanged terminal and then deliberately
changes one stage tail byte in the test observer. The complete oracle rejects
it on each machine. Offline controls separately corrupt return value, callee
save, CR3, entry count, plan guard, owner byte, stage tail or physical byte.
They do not alter production HIA.

`validation/owned-usercopy-terminal-20261212/` contains the retained report,
receipt and original archive construction identity. The complete evidence is
published under the `terminal/` logical prefix in the
[shared multipart capsule](../validation/owned-usercopy-runtime-20261212/README.md):
terminal build, ordinary planner build,
guest executables, full debug streams, fixture roots, expected roots, commands
and source snapshots. All **1,631 files / 127,462,178 uncompressed bytes** were
reread from the compressed archive and hashed. External locked compiler,
emulator and system tool binaries remain separately identified prerequisites.
This is not a whole-toolchain binary archive.

| Retained identity | SHA256 |
| --- | --- |
| HIA source, 38,195 bytes | `abb9db9e0757c2569b113ec0990d79f2fbf5f5980ed2feed290b7ad5985dce77` |
| Named native object | `f0a2706ff3f88f4808e6c628b9b482dc8eb78d31c320506100a2bb109065cfcf` |
| Complete guest report | `f273a3c6dc7d2edb97f05214e00573b0ab77af57c430f91e1e42d44d193f0107` |
| Original gzip construction, 11,194,197 bytes | `fcfd5afc9ce0c12e580a3bf39fe8bf02aafd1450187ed149461412ec123d5aaa` |

## Reproduction

Use fresh output directories, the qualified compiler directories, and the
launcher/actual emulator binary identified in the retained report. The two
`USERCOPY_QEMU_*` variables below designate those local executable paths.

```sh
python3 tests/disk_init_usercopy_transfer_build_support.py \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --output build/owned-usercopy-terminal

python3 tests/test_disk_init_usercopy_transfer.py \
  --transfer-report build/owned-usercopy-terminal/report.json \
  --core-compiler .toolchain/compiler/native-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --qemu "$USERCOPY_QEMU_LAUNCHER" \
  --qemu-binary "$USERCOPY_QEMU_BINARY" \
  --output build/owned-usercopy-terminal-controls
```

A smoke run may select one fixture with `--case`. The complete campaign omits
that option and runs both machines. This evidence does not qualify arbitrary
address spaces, page faults, SMP, concurrent VM changes or unbounded buffers.
