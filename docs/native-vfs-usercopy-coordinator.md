# Native HIA VFS user-copy coordinator

[`src/x86_vfs_usercopy_coordinator.hepta`](../src/x86_vfs_usercopy_coordinator.hepta)
owns the complete resident-VFS call sequence: admission, native user copy,
copied-prefix publication and commit. Its two exported functions call the
unchanged VFS providers and the separately qualified native copier. The guest
fixture supplies boot, the handler-address query and final observation; it
does not sequence the VFS operations or publish a copied prefix.

The final campaign passes **52 PC/Q35 executions**, with 52 observed native
coordinator calls and 22 recovered supervisor page faults across 26 cases.
This is a callable **CPL0 component** over exclusive resident roots and the
fixed two-page user window. Real syscall entry/exit, general process memory
ownership and full Linux read/write acceptance remain open. Full Linux
acceptance remains **HOLD**. The earlier
[assembly-coordinated VFS campaign](native-usercopy-vfs.md) and
[native transport qualification](native-usercopy.md) retain their original
scope and evidence. The new
[retained publication evidence](../validation/native-vfs-usercopy-coordinator-20261210/README.md)
contains the released compiler and final coordinator campaign with reread
artifact manifests.

## Public function and memory contract

The exports are `native_vfs_read_usercopy` and `native_vfs_write_usercopy`.
Both have the same typed signature:

```text
(request:mutbuf, stage:mutbuf, state:mutbuf) -> u64
effects(privilege,read,write,trap)
```

The checked borrowed-view ABI expands each view into a pointer and length:

| Argument | SysV pointer | SysV length | Required extent |
| --- | --- | --- | --- |
| Request | RDI | RSI | 136 bytes |
| Stage | RDX | RCX | 4,096 bytes |
| VFS state | R8 | R9 | 9,024 bytes |
| Result | RAX | — | Full 64-bit count or encoded negative errno |

All three resident roots must be mutually disjoint, valid for the entire
call, and exclusively owned. State includes the existing canonical VFS data
and exec-pin tail. The original captured syscall number, FD, user address and
count remain at offsets 0, 24, 32 and 40. The copied-prefix word occupies
offset 128. The coordinator changes that word only after copying returns a
valid prefix. It does not replace the original request count with the admitted
or copied count.

The caller also retains the [transport's machine contract](native-usercopy.md):
CPL0, IF0, CR0.WP1, four-level paging, SMAP0, a stable single-BSP execution
context, resident code and stack, no live red zone, and no nested/NMI work or
concurrent mapping changes. This coordinator's guest profile additionally uses
DF0, as required when calling the ordinary SysV providers. Resident and user
storage must be physically disjoint, and the caller owns both the mappings and
the backing of `[0x600000,0x602000)`. Numerical disjointness alone does not
establish that ownership. The queried PF entry and copy entry use the same
virtual code alias.

These are explicit caller preconditions. The new compiler does not prove
physical nonaliasing, page residency, scheduler exclusion or mapping ownership.

## Native operation order

| Export | Admission or staging | Copy direction | Commit |
| --- | --- | --- | --- |
| `native_vfs_write_usercopy` | `vfs_write_preflight` | User to stage, direction 0 | `native_vfs_write_commit` |
| `native_vfs_read_usercopy` | `vfs_read_stage` | Stage to user, direction 1 | `vfs_read_commit` |

The implementation first checks all three root lengths. A malformed extent
returns full-width `-EIO`. The fixed providers return an admitted count in
`0..4096` or an encoded error. Admission errors return unchanged; zero admission
returns without a copy or commit.

After positive admission, the coordinator reads the original user address and
creates `borrow.mut_range(stage,0,admitted)`. The borrowed view supplies the
resident pointer and exact admitted length to the raw copier without adding a
pointer-conversion operation. Temporary request loans and the stage-prefix
loan end before their parent roots are reused.

The returned prefix must be no greater than the admitted count. The
coordinator then writes it to request offset 128 and calls the existing commit
provider. A first-byte user fault produces prefix zero after positive
admission, so commit distinguishes it from a zero-length operation. A partial
copy commits only the completed prefix. Reads retain the existing separation
between staging file bytes and advancing the shared cursor at commit.

Raw `-EINVAL` and `-EFAULT` return before prefix publication or commit. An
unexpected out-of-range copier result becomes `-EIO`. Read staging can already
have populated the scratch stage when a raw admission error is returned; this
does not imply that every root is unchanged on every error.

The existing VFS semantics remain authoritative. In particular, a first-byte
copy fault on a sparse write can still lead commit to publish a zero-filled
gap under the bounded RAM/shmem contract, extending inode size/generation
without advancing the cursor. Ordinary append first-byte failure preserves
the file state. These cases are inherited from the unchanged providers and
independent fixtures.

## Privileged effects and object identity

The separate source profile is `hepta.hia.program.kviews.v1`; its compiler
source profile is `hepta.hia.kview-compiler.v1`. The new overlay reuses the
existing subview bounds checks, loan rules and register ABI. It adds a
`privilege` effect with bit value 16. Both local function calls and imported
view calls require the caller's effects to contain the callee's effects.

The only admitted privileged import is exactly:

```text
native_usercopy(u64,mutbuf,u64) -> u64
effects(privilege,read,write,trap)
```

Its effect mask is 30. The first scalar is the user address, the view is the
stage prefix, and the last scalar is direction. Flattening produces the
unchanged raw copier's RDI/RSI/RDX/RCX interface. The two coordinator functions
use only directions 1 and 0 respectively. Query direction 2 remains separate
boot setup. Other privileged imports, altered raw-copy parameter/result
types, missing effects and privilege omission in callers are refused.

The coordinator object records `.hia.kabi`, magic `HIAKVW01`, and contract 2.
It contains two export and five import records, with six external call sites.
It has no `.hia.abi` section. The raw copier acquires no ordinary or privileged
borrowed-view ABI metadata; its fixed machine contract remains separately
qualified and its implementation bytes remain unchanged.

[`build_hia_vfs_usercopy_coordinator.py`](../tools/build_hia_vfs_usercopy_coordinator.py)
binds the fixed graph using the same sealed bytes for admission and linking:

| Part | Objects | Metadata and declared external calls |
| --- | --- | --- |
| Existing ordinary VFS providers | 6 | 11 ordinary ABI records; 5 relocations |
| New native coordinator | 1 | 7 `.hia.kabi` records; 6 relocations |
| Existing native copier | 1 | Separately locked raw object and text |

The unchanged ordinary native gate admits only the six ordinary objects and
refuses each privileged object separately. A host structural observer checks
the coordinator's four nonprivileged import signatures against the ordinary
providers, and binds the privileged edge to the exact qualified copier.
This is fixed-graph source, ABI and byte verification. It does not implement a
general native privileged-object admission or linker gate.

## Compiler qualification

The release lock is
[`compatibility/hia-kernel-views-toolchain-lock.json`](../compatibility/hia-kernel-views-toolchain-lock.json).
Its new native compiler is built from the existing locked kernel compiler,
followed by three native successor rebuilds. All four executables are
byte-identical; compilation runs with an empty PATH. Python authors ordinary
HIA source and observes the results. Native HIA emits the compiler and
coordinator machine code.

Release qualification records 29 compile refusals, two identical coordinator
compilations, and six byte-identical comparisons between the old ordinary
compilers and the new compiler. The original kernel, core, views, subviews and
user-copy locks remain exact. The release binds a canonical set of 32 source
inputs independently of which Python caller imports the validator, as well as
the pinned upstream authoring manifest and compiler sources.

| Artifact | SHA-256 |
| --- | --- |
| Native compiler | `c85cd95930eaee6ddaaefb9287064caa5988590a96f95c9eb9a5eee11a0b9cb8` |
| Coordinator source | `283b36f30763915c8ae8c1a4419d16089db2980a5d89a00f0e7d5deeff706f18` |
| Coordinator object | `caeb921db98bc81f34528b415270c89971f3fcd0434002d2bc71f0d4a018f125` |
| Coordinator text | `e68aabe8da6fb834dc57a04abb81ba9b695f8045d039d240fac9667fc17a8ee1` |
| Canonical input manifest | `167d69d623612cdf247514880f49692f92c481ae4423bbc2ac74d3217dc13544` |

## Guest qualification

The final unfiltered campaign passes all 26 fixtures on both PC and Q35:
52 executions, 52 coordinator calls and 22 actual recovered page faults.
Every run compares all 21,448 request/stage/state/user bytes and the full-width
result against the unchanged independent model. Cases include ordinary and
full-page transfers, empty/EOF and early FD/permission results, first-byte and
eight-byte partial faults, read-only source/destination permissions, admission
ending before a missing page, sparse writes, append and shared-cursor aliases.

[`tests/test_x86_vfs_usercopy_coordinator.py`](../tests/test_x86_vfs_usercopy_coordinator.py)
records one coordinator invocation per run. The old intermediate
admission/copy/commit counters remain zero; the fixture does not manufacture
them from expectations. The totals do not claim measured leaf copy or commit
call counts. Actual hardware events bind to the existing native fault
instruction, CR2, access error, direction, stage pointer and live prefix.
The driver checks that the nested native stack is resident and call-aligned,
that it unwinds completely, and that guards, callee-saved registers, GS bases
and page permissions are preserved.

Every linked native text byte is checked with only the declared relocations
applied. ELF32 conversion must preserve the entire executable text. Initial
request, stage, state and physical user backing must match the fixture bytes
in both ELF64 and ELF32 RW identity load segments. The final campaign rereads
174 source inputs, 14 tool identities and 1,703 retained artifacts. A filtered
smoke run cannot receive full-campaign credit. The fixture uses a 262,144-byte
resident stack; this is an observed bounded configuration, not a proof of a
general kernel stack bound.

| Final receipt | SHA-256 |
| --- | --- |
| Released compiler `report.json` | `2e10d60f97976134f371d79801c366ef202e10ce65d536a76c95f88d28167600` |
| Guest `report.json` | `02ee53b5ef0024309a8bb6d9a5c3be9448bbbbf90fdf90e0c08a11768fd67991` |
| Guest `native-graph/report.json` | `cda8ee15c999876abebd30b5945495759fa818cce4346767b8a89e8fdec84671` |

## Reproduce

Start with the qualified core, kernel, views, subviews and user-copy compiler
directories. Core/views authoring uses clean Hepta pin
`f33d8da316de8fdf27b504371f1a5310997ff548`; kernel/user-copy uses
`565ee9bb13c06e6aaf748611747617379b76c4c2`. The following are the successful
local release and campaign invocations. Each output directory must be fresh;
choose new output names when retaining earlier runs.

```sh
python3 -B tools/bootstrap_hia_kernel_views.py \
  --root .toolchain/hepta-core \
  --kernel-compiler-dir .toolchain/kernel-compiler-r2 \
  --views-compiler-dir .toolchain/link-views-compiler \
  --subviews-compiler-dir .toolchain/link-subviews-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output .toolchain/kernel-views-release1

python3 -B tests/test_x86_vfs_usercopy_coordinator.py \
  --compiler-dir .toolchain/kernel-views-release1 \
  --usercopy-compiler-dir .toolchain/usercopy-compiler-release2 \
  --views-compiler-dir .toolchain/link-views-compiler \
  --subviews-compiler-dir .toolchain/link-subviews-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --qemu .toolchain/bin/qemu-system-x86_64 \
  --qemu-binary .toolchain/qemu-root/usr/bin/qemu-system-x86_64 \
  --output build/native-vfs-usercopy-coordinator-final1
```

The guest command also runs the focused graph builder and retains its
`native-graph/report.json`. To build only the graph, use
`tools/build_hia_vfs_usercopy_coordinator.py` with the same five compiler
arguments and a fresh `--output`; omit both QEMU arguments. A graph build does
not count as guest execution. `--qemu` identifies the launcher and
`--qemu-binary` the real emulator binary; they may identify the same system
executable on another host.

The Make targets `bootstrap-hia-kernel-views` and
`test-native-vfs-usercopy-coordinator` expose the same operations. Select the
new compiler with `HEPTA_KERNEL_VIEWS_COMPILER_DIR`, the unchanged copier with
`HEPTA_USERCOPY_COMPILER_DIR`, and the guest output with
`NATIVE_VFS_USERCOPY_COORDINATOR_OUTPUT`; the existing core/views/subviews and
QEMU variables remain in use.

## Remaining integration obligations

Common-router adoption and real syscall capture/return have not been exercised
by this CPL0 call fixture. Process-owned address spaces, concurrent unmap,
preemption, signals, SMP, SMAP and general fault recovery remain outside the
fixed-window contract. The host graph observer is still part of qualification;
a general native privileged admission gate and a general ownership proof
remain open. Boot and final observation still contain explicit non-HIA code.
This component therefore closes the bounded assembly VFS sequencing gap only;
it does not close the full-HIA target-purity or complete Linux acceptance gates.
