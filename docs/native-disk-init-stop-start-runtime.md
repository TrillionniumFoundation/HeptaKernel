# Native HIA fatal-stop publication in the disk-init runtime

The stop-start layer appends the unchanged `native_disk_init_stop_start` caller
to the preceding 91-object runtime. The resulting inventory contains 92 native
objects. Its existing `native_disk_init_stop_report` terminal is shared with the
new caller, so the runtime still contains one original reporter object.

This moves fatal-state publication and report observation into HIA. The
architecture boundary retains interrupt disable, argument transport, stack
alignment and restoration, and the unconditional halt loop. Whole-Linux
acceptance remains `HOLD`.

## Publication and transport

The component consumes two disjoint mutable roots: the resident 512-byte runtime
root and the 16-byte stop observation root. Its fifth machine argument carries
the complete original fatal status. Accepted calls perform these operations in
order:

1. Publish the original 64-bit fatal status at runtime offset 24.
2. Publish stopped = 1 at runtime offset 120.
3. Increment the observation counter at offset 0 with unsigned 64-bit wrap.
4. Read the preserved phase at runtime offset 16.
5. Call the unchanged reporter with that phase and the original status.
6. Publish the reporter's complete result at observation offset 8 and return it.

The reporter result never replaces the original fatal status. The phase and the
other 496 runtime bytes remain unchanged. Incorrect root lengths return `-22`
without writes or imported calls. The component source and exact field contract
are retained in `src/disk_init_stop_start.hepta` and
`compatibility/disk-init-stop-start-abi.json`.

The architecture transport passes the runtime pointer and length in RDI/RSI,
observation pointer and length in RDX/RCX, and original RAX status in R8. The
original R12 save, aligned call and exact stack restoration remain around this
five-word invocation. After every result, execution enters the original
`CLI; HLT; JMP` loop. There are no new resident roots.

Physical root ownership, disjointness, exclusive single-BSP use, masked
interrupts, and a valid stack remain runtime entry obligations. A typed `mutbuf`
does not itself establish the physical authority of the assembly-supplied
address.

## Native custody and separate bootcall metadata

`tests/disk_init_stop_start_runtime_build_support.py` authenticates the exact
bytes of `callback-finish-runtime/report.json` before parsing the preserved
predecessor. It invokes the predecessor's original verifier and requires the
first 91 object paths and digests to remain identical and in the same order.
Every predecessor field remains unchanged except the explicitly extended
inventory, source, compiler and output fields.

The existing component builder independently compiles its caller and original
reporter twice with an empty `PATH`. The runtime layer requires its reporter's
complete compiler output and renamed object to match the predecessor reporter
byte for byte. Only the caller is appended to the final link. The independent
two-object component image remains a static inspection artifact and is never
loaded or executed on the host.

The caller uses the released `hepta.hia.program.bootcall.v1` compiler and
contract 6. Its `.hia.babi` section contains `HIABCW01`, one export record and
one reporter import record, for exactly 672 bytes. The export has mutable-buffer,
mutable-buffer and u64 parameters, u64 result, and privilege/read/write/trap
effects. The imported reporter accepts two u64 values and has privilege/trap
effects. Its original kernel-profile source and compiler remain pinned.

Both ELF containers must preserve the complete nonallocated `.hia.babi`
section, including its type, flags and alignment. The verifier compares the
entire new caller text after resolving its one declared relative call to the
existing reporter. It also compares the entire original reporter text, retains
all 91 predecessor text bindings, rejects overlapping object ranges, and checks
that the two final images describe identical native regions. Final linking uses
sealed snapshots of all 92 objects and the assembly observer.

The ordinary closed-graph list is unchanged. No bootcall record is translated
into ordinary `.hia.abi`, and no additional ordinary graph or general mixed
profile native prelink gate is claimed. The source of these structural rules is
`tools/bootcall_contract.py`; compiler release qualification is enforced by
`tools/bootstrap_hia_bootcall.py` and its unchanged committed lock.

## Stack and execution evidence

The boot, fault and syscall stack analyzers traverse the added coordinator and
its original reporter. The direct stop envelope retains its 16-byte caller debt.
The fault proof includes the original 176-byte hardware/stub/register prefix;
the same-stack syscall refusal includes the derived 224-byte callback prefix.
Fault capture and stop publication execute sequentially, so their separate
peaks are compared rather than added together.

The reservations and admission rule are unchanged: three times the largest
measured path bound plus 4,096 bytes must fit the existing stack. The relevant
reservations are 65,536 bytes for boot, 16,384 bytes for faults and 262,144 bytes
for syscalls. A current runtime binding must require the fault path kind
`hia-stop-start-v1`, so a historical direct-reporter path cannot receive credit
for the new ownership migration.

These values describe the required checks, not a new measured result. Native
build and structural binding reports have zero guest-execution credit. A
runtime claim requires freshly retained stack reports, transport and binding
controls, and guest campaigns against the exact final image and qualified QEMU
binary. Existing stop/fault scenarios must still observe the original reporter
output and halt behavior. Further faults, nested interrupt entry, SMP, compiler
correctness and general Linux compatibility retain separate obligations.

## Reproduction

Build the released bootcall compiler with `tools/bootstrap_hia_bootcall.py`,
using the repository's locked Core, kernel, views, subviews, disjoint, VM views,
user views and anoncall compiler dependencies. The release validator rejects a
candidate-only bootstrap report. Pass its directory to the runtime builder as
`--bootcall-compiler-dir` together with the existing compiler arguments.

The standalone source component can be reproduced with:

```sh
python3 -B tests/disk_init_stop_start_build_support.py \
  --bootcall-compiler-dir build/bootcall-compiler \
  --kernel-compiler-dir build/kernel-compiler \
  --output build/disk-init-stop-start-native-ssa
```

The runtime layer is selected by `tools/build_disk_init_runtime.py` and the
immutable cache wrapper. Its `build`, `verify_build`, `read_preserved_runtime`,
`stop_start_text_binding` and `linked_binding` functions expose the original
component, authenticated runtime91 receipt, complete new metadata/text and
shared-terminal proof to the focused runtime tests. Rebuilding the runtime and
running its stack, binding, transport and guest tests remain separate steps.
