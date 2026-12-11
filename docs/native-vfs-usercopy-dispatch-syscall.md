# Native HIA dispatch in the resident CPL3 read/write seam

This composition moves syscall-number selection into HIA. It extends the
[ordinary CPL3 user-copy composition](native-vfs-usercopy-syscall.md), while
preserving its separately qualified entry, frame adapter, return, user copier
and read/write providers. The default kernel boot target remains unchanged.

## Interface and ownership

The new `native_vfs_usercopy_dispatch` entry accepts three mutable views:

| Argument | Exact extent | SysV register words |
| --- | ---: | --- |
| Request | 136 bytes | RDI pointer, RSI length |
| Stage | 4,096 bytes | RDX pointer, RCX length |
| Canonical VFS state | 9,024 bytes | R8 pointer, R9 length |

The result is the complete 64-bit RAX value. The caller owns resident,
nonaliasing roots for the entire synchronous call. The existing coordinator
and copier retain their fixed user-window, physical nonaliasing, single-BSP
and interrupt-state requirements.

After checking the root extents, the dispatcher reads the full `u64` number
at request offset zero and ends the temporary read loan before calling a
coordinator with mutable views:

| Request number | HIA action |
| --- | --- |
| `0` | Call the unchanged native read coordinator locally. |
| `1` | Call the unchanged native write coordinator locally. |
| Any other complete `u64` value | Return full-width `-ENOSYS`, preserving all roots. |

This is the raw request interface of this composition. Linux signed-low32
syscall normalization belongs to the separate
[common Linux entry adapter](native-linux-vfs-entry.md). A high32-tagged raw
request rejected here does not establish Linux rejection of that syscall
number; the normalization adapter must be applied at the appropriate boundary
when these components are integrated.

## Preserve the existing compiler qualification

The existing kernel-view compiler receipt binds the original coordinator
source, contract inspector and original object. Those inputs remain unchanged.
The new graph has a complete HIA source module, graph contract and lock.

Its builder verifies the complete new source against the exact original
coordinator translation unit and its extracted dispatcher function. The only
change to the original declaration area is the additional export. All five
imports and all four original function bodies remain verbatim, with equality
enforced on every build. The builder records the original source, complete new
module, extracted function, compiler input and object identities. The stored
source is itself a complete HIA translation unit; the whole-target checker
uses its unchanged source-language rule.

The new calls into read/write are local calls in one translation unit. They
do not add a privileged external import or relax the existing compiler rule
for `native_usercopy`. The original ordinary gate and original two-export
coordinator remain independently usable.

| Object property | Original coordinator | New dispatch composition |
| --- | ---: | ---: |
| Exported functions | 2 | 3 |
| External imports | 5 | 5 |
| `.hia.kabi` records | 7 | 8 |
| ELF symbol-table records | 9 | 10 |
| External call relocations | 6 | 6 |
| Metadata contract | 2 | 2 |

The separate host graph inspector checks this exact composition and its
loaded bytes. It is not a general native privileged-object linker, and the
object is not promoted into the ordinary `.hia.abi` profile.

The compiled object preserves the original 6,221-byte internal-function
prefix. The new dispatcher adds 1,697 internal bytes before the compiler's
99-byte public SysV wrappers. The original read/write wrappers therefore move
to offsets 7,918 and 8,017; the dispatcher wrapper starts at 8,116. Each moved
wrapper preserves all instructions except the exactly decoded relative CALL
displacement, which still targets its original internal body. The complete
new text is 8,215 bytes. The original whole text is not an unchanged prefix.
The first compile-only observer assumed otherwise and failed; that original
report remains retained alongside the corrected observation.

## Actual entry and remaining assembly

The new fixture invokes the dispatcher unconditionally after the original
frame adapter creates the request. Assembly no longer chooses the read/write
provider or produces the unsupported-call result. A counter immediately
surrounding the call records dispatcher invocations; read/write/unsupported
input classifications are reported separately from measured entry counts.

Assembly still marshals views, initializes the copied-prefix sentinel,
invokes the unchanged frame adapter, and observes the result. Adapter operation
zero receives exactly the 128-byte request prefix. Adapter operation one
publishes the full result into the 160-byte captured frame. Native HIA performs
the qualified capture and return; assembly retains boot, user stimulus and
the completion observer.

The complete 21,448 request/stage/state/user bytes and captured/returned frames
remain the comparison boundary. Copy admission, checked stage borrowing,
prefix publication and commit stay in the original HIA functions.

## Strict ordinary qualification

The unfiltered final campaign runs the six original mapped workloads and two
additional mapped workloads on PC and Q35. The latter preserve complete raw
numbers `0x100000000` and `0x100000001` and require full-width `-ENOSYS` with
unchanged roots. No new data-copy fault scenario is used.

| Actual observation | Count |
| --- | ---: |
| Cases | 8 |
| Guest executions | 16 |
| Native SYSCALL captures | 48 |
| Dispatch attempts / completed dispatch returns | 48 / 48 |
| Completed CPL3 returns | 48 |
| Classified read/write requests | 32 |
| Unsupported results | 16 |
| Completion-only INT80 observer events | 16 |
| Data-copy page faults | 0 |
| Complete root bytes checked after each call | 21,448 |
| Frozen sources / tools / artifacts reread | 186 / 17 / 1,421 |

Both loaded ELF formats bind the exact CALL instruction, target and return
continuation. The runtime records both call and completed-return counters,
target/continuation addresses and pre/post stack pointers. Complete root,
capture-frame, returned-register, GS and stack observations match. The 32
read/write requests are input classifications; internal leaf-entry counts
are not independently measured.

| Retained identity | SHA-256 |
| --- | --- |
| Final campaign report | `2e6b9584a17b1ff3f41a8875cdcf3c951199479f21506bc98f476591dd1bde30` |
| Strict graph report | `e6ca2eedd3a54404179c3a19ccfdd4d3815027640964dc9931b6f05c82198ae3` |
| Graph lock | `7334eb60510d009ffcb4cf43456932c2127825eb8cca0250434577417f6a24ff` |
| Composed object | `bf200e1ab1a4fa41cf147f0354a7e3328204138a1fac06927679149d01cea8b2` |
| Native text | `142d951e3fdec717841fbf348f9d0d942d7f41d3270ab73f9c6c560bb77beb1f` |

An earlier successful runtime retained the new function as a headerless source
fragment. The unchanged whole-target checker correctly did not count that
file as a complete HIA module. The stored source now equals the exact complete
11,187-byte compiler input from that run. All native object and linked image
bytes remain identical, while this fresh final2 campaign binds the corrected
source custody. The earlier runtime is retained as history and is not added
to the current qualification counts.

The [complete evidence capsule](../validation/native-vfs-usercopy-dispatch-syscall-20261210/)
retains the original failed compile-only observation, corrected candidate,
strict final graph and all actual guest observations. The final driver rebuild
is also the strict published-lock check; there is no duplicate standalone
rebuild credited as additional runtime coverage.

## Scope

The qualification for this graph uses ordinary, fully mapped user buffers.
It does not inherit fault-execution counts from the previous copier or CPL0
coordinator campaigns. Syscall-time fault recovery, process-owned roots,
preemption/SMP ownership, general privileged linking and default boot adoption
remain separate work. Full Linux acceptance remains **HOLD**.

The new Make target is `test-native-vfs-usercopy-dispatch-syscall`, with output
selected by `NATIVE_VFS_USERCOPY_DISPATCH_SYSCALL_OUTPUT`. It uses the existing
Core, kernel, borrowed-view, checked-subview, user-copy, kernel-view, syscall
capture and user-frame compiler directories. The native-usercopy workflow
reproduces those compiler profiles before running this additional composition.

## Published CI verification

The dedicated workflow passed at main commit
`dff902874124938c65d8762ab1ec36b92689b61a`, including the new native dispatch step:
[run 48712924490](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/48712924490).
Independent download verification checked all 1,421 reported artifact hashes
and all 186 source hashes against that exact Git commit. The remote campaign
again records 16 guests and 48 completed native dispatch calls and CPL3 returns.

The [CI evidence capsule](../validation/native-vfs-usercopy-dispatch-ci-20261210/)
retains the complete dispatcher subtree, original workflow job log, remote
metadata and per-member archive hashes. Its original remote report SHA-256 is
`73ff02dc82c1384b8951ea884ba03a9b503e7fce7d0b0fccafba8ff3b78ae8ce`.
Other workflow failures remain separately recorded; this success does not
change the full Linux acceptance status.
