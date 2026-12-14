# Ordinary exec FD transaction host qualification

## Scope and commands

This campaign invokes only the two ordinary entries from
`src/disk_init_exec_fd_plan.hepta` on disjoint, fully allocated host buffers.
It does not invoke syscall 59 in a guest, copy user pointers, admit an ELF
image or argv/envp, switch mappings, publish live descriptors, replace a
process, or qualify a privileged exec path. The default disk runtime still
returns ENOSYS for execve.

The production graph retains the complete original `fd_exec_close` provider.
Both callers and that provider use the existing released disjoint compiler
and the unchanged native capacity-24 prelink gate: two objects, four ABI
records and one import relocation.

First, the optional pure preparation mode checks the complete fixture
inventory, independent byte model and bounded source-change anchors:

```sh
python3 -B tests/test_disk_init_exec_fd_plan.py --prepare-only \
  --output build/exec-fd-plan-prepared
```

This writes a separate PREPARED schema. It records zero native owner calls,
zero compiler executions and zero guests; host and runtime qualification
remain false. It does not consume or qualify a native report.

The full path requires the dedicated strict component report:

```sh
python3 -B tests/disk_init_exec_fd_plan_build_support.py \
  --core-compiler build/ext2-syscall-core-compiler/native-compiler \
  --disjoint-compiler-dir build/ext2-syscall-disjoint-compiler \
  --output build/exec-fd-plan-native
python3 -B tests/test_disk_init_exec_fd_plan.py \
  --native-report build/exec-fd-plan-native/report.json \
  --output build/exec-fd-plan-host
```

All output directories must be fresh. These command examples grant no
execution credit until their retained reports actually pass.

## Independent terminal-byte model

The Python oracle parses canonical FD and OFD rows into tuples. It checks
the finite FD-to-OFD graph independently of every production HIA predicate:
descriptor tags, access correspondence, exact reference counts, APPEND
encoding, inode extents and the current executable pin. It preserves the
original contract that FD generations may be zero, while a live OFD
generation must be positive.

A request contains version, the complete 64-bit syscall number, expected
execution epoch, candidate inode, expected candidate inode epoch and a
reserved word. Refusal ordering is explicit: exact shapes, request framing,
full syscall number, canonical graph/pin, both epochs, original writable
OFDs, then required generation headroom. The candidate is never treated
as admitted ELF or a resolved filename.

For a valid request, the model constructs a new transaction from zero bytes,
copies the complete request and canonical baseline, closes selected private
FD rows, writes ascending release records, and counts all selected aliases
per OFD. Each affected OFD generation advances once. Reference counts
decrease by the aggregate closures. A final release clears inode, cursor,
access and APPEND; a still-referenced OFD preserves these fields.

The model includes every byte of the 18384-byte transaction: the 64-byte
header, 48-byte request snapshot, 9024-byte baseline, 9024-byte staged state,
8-byte provider request and 216-byte release reply. Staged inode data and
the complete current pin remain unchanged. The header's next-exec-epoch
hint is not a live executable-pin publication.

The readonly validator is compared with full request and full canonical
snapshot equality, then with the independently reconstructed complete plan.
It must preserve all three roots on success and every refusal. A snapshot
mismatch is not collapsed into the private-plan inconsistency errno.

## Planned original workload

The original inventory contains 2609 normally returning calls. It includes:

- All 256 CLOEXEC masks for four FD/OFD alias layouts, each followed by
  readonly validation: 2048 calls. Layouts include unique descriptions,
  all aliases sharing one description, pairs of aliases, and vacant FDs.
- Replanning on the same owned allocations and a refused request that reuses
  an existing READY transaction. Preflight refusal must preserve that READY
  word and every other transaction byte.
- 38 calls with malformed root lengths, with every declared extent fully
  allocated. These check terminal refusal behavior without inferring
  payload-read order from an absence of faults.
- Invalid request words, high-word aliases of syscall 59, malformed complete
  canonical graphs, inactive and active pin conditions, and refusal
  precedence when more than one later condition is invalid.
- Candidate writers both with and without CLOEXEC. A writer remains
  ETXTBSY even if its descriptor would be closed by the plan. A writable
  OFD for the other inode does not block the candidate.
- Affected and unaffected FD/OFD generation exhaustion, execution-epoch
  exhaustion, full-width inode epochs including zero and UINT64_MAX,
  final-release versus continuing-alias state, and APPEND preservation.
- Full-baseline freshness probes across FD, OFD, inode payload and pin
  boundaries; every byte of the request snapshot; and corruptions across
  all staged metadata words, the header, release fields and unused tail.

All inputs are ordinary owned storage. There are no deliberate faults,
protected pages, fabricated pointers, invalid-memory probes or altered
machine-code executions.

## Meaningful normal-return controls

The campaign adds 26 original control witnesses and 26 separately compiled
caller-source controls. Each control must compile twice with identical
empty-PATH output, retain the exact two-export and one-import ABI, pass
the original capacity-24 prelink gate, and preserve the complete original
provider object.

The changes cover wrong shapes and error results, high syscall-number aliases,
canonical and pin admission, epoch checks, candidate writers, execution/OFD
headroom, aggregate references and generation increments, continuing OFD
fields, private staging and snapshots, ready/count publication, readonly
freshness, full release packets and CLOEXEC selection. Every control uses
a bounded normal-return witness and must differ from the independent oracle.
Neither instruction patching nor a fault outcome is used as a witness.

Ten further graphs retain the original caller and compile a clearly
identified ordinary provider fixture. Only the original provider's
`write_header` function is changed. Its normal bounded descriptor writes
still occur before the fixture returns or changes reply words. The fixtures
exercise nonzero u32 status values 1, 0x80000000 and 0xffffffff; exact
-EOVERFLOW versus other full-u64 errno values; a low-32 errno alias;
nonzero reply status including high bits; a wrong release count; and an
unexpected word in the legally allocated unused reply tail.

The oracle separately models private provider effects on those refusal
paths. A provider status is not confused with a semantic errno, and a zero
status with inconsistent reply bytes cannot publish READY. The fixture
graphs are not counted as preserved original-provider behavior or live
exec observations.

The complete planned host inventory is therefore:

| Category | Planned native entries |
| --- | ---: |
| Original campaign | 2609 |
| Original caller-control witnesses | 26 |
| Compiled caller controls | 26 |
| Controlled ordinary provider graphs | 10 |
| Total | 2671 |

The 36 changed source graphs are ordinary, separately compiled control
artifacts. No machine bytes are authored or modified by Python.

## Readback and attribution

Each call retains all three owned roots and 384 guard bytes. The logical
exact-root total is 27456 bytes; malformed larger extents are also fully
allocated and compared. Both request and live canonical roots remain
unchanged on every unmodified caller path. Validation preserves the
entire transaction as well.

The complete before/after storage is journaled immediately after a normal
native return, before oracle comparison, so an unexpected semantic failure
retains its actual bytes. The compressed trace is replayed against a freshly
reconstructed seeded inventory and independent oracle. Replay performs zero
native calls. It checks all guards, all allocation ranges, documented
same-allocation reuse, both attempt/return records and all saved bytes.

Counts distinguish prepare and validate entries, original graph calls,
compiled caller controls, and controlled-provider graphs. Original-provider
admission counts describe which production prepare paths must reach the
statically bound import; provider entry itself is not instrumented and is
not reported as a separately observed C callback.

The strict build report, exact source closure, compilers, linker, decoder,
interpreter, original and control objects, complete loaded native text,
metadata, graph admission artifacts, source changes and saved roots are
reread before PASS. Every changed graph is linked from sealed exact object
bytes under the unchanged ordinary gate.

The report keeps runtime, default execve, actual image replacement and
privileged qualification false or zero. It does not infer intermediate
READY-store order, atomic publication or process commit from terminal
host bytes.

## Lifetime and remaining boundary

Private plans may be discarded after any other fallible preparation. A
future real exec owner must keep the live process unchanged until it has
qualified pathname, ELF, argv/envp, physical pages, mappings and return frame,
then hold exclusive ownership from final freshness validation through the
actual metadata/mapping commit. A READY word is not that commit.

The persistent NONBLOCK sidecar at context+119040 lies outside the 9024-byte
canonical root and this oracle. Full canonical freshness cannot claim
freshness of that sidecar. A future real commit must be enclosed by the
complete NONBLOCK begin/end interval, preserve current bits for continuously
live OFDs, clear final releases, and exclude free-to-new reuse of the same
slot within one interval.

The unchanged standalone stack policy is 65536 bytes with the threefold
native bound plus 4096 reserve. Both exports are measured with their complete
reachable native helpers and the original provider. The full default
syscall callback stack must be proved again before any runtime adoption.

This host campaign is an isolated FD-transaction qualification. It neither
duplicates the existing privileged argv/envp/ELF implementation nor makes
the existing fixed virtual layout compatible with the default runtime.
Full Linux acceptance remains HOLD.

## Dedicated CI receipt

`.github/workflows/native-hia-exec-fd-plan.yml` runs on the isolated
`codex/hia-exec-fd-plan-*` branches or explicit dispatch. It first parses
both Python files and runs the zero-native preparation path, then reproduces
the five existing Core/kernel/views/subviews/disjoint compiler releases.
It runs the strict two-object build and complete host campaign, and only
then writes `heptakernel.disk-init-exec-fd-plan-ci.v1` with status PASS.

The final receipt requires all 2671 entries, 2635 original-graph entries,
26 normally returning caller controls, ten controlled provider graphs,
41 original-graph shape refusals and complete readback for every call. It
rechecks both complete native stack chains under 65536 / 3x+4096, the exact
old provider object, both exported entry texts, all 1344 metadata bytes and
the unchanged capacity-24 gate. It records original-provider admissions
separately from direct import observation, which is not instrumented.

The pinned upstream checkouts use the repository's existing ignored
`.toolchain/hepta-core` and `.toolchain/hepta-kernel` directories. Their
original Git pins and bootstrap inputs remain unchanged. Before the final
receipt, CI requires an empty tracked diff and an empty complete porcelain
status, saving and printing that status so any unexpected source change is
visible. No new ignore rule is introduced.

All five compiler output directories and the full prepared, native, host,
CI and source-state directories are uploaded even after failure. The
isolated job uses a 45-minute budget and does not run a guest or add a
default runtime target.

The local preparation path has returned PREPARED for all 2671 model
entries with zero compiler, native-owner or guest executions. A builder
contract assertion was corrected to require that READY publication is not
atomic and that validation is not a lock or commit, exactly as the unchanged
ABI specifies. The full host campaign and this new CI workflow remain
pending; pure preparation does not qualify native behavior.
