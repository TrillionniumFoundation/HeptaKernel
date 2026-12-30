# CRC16: original-tool native qualification

This qualification driver covers the existing `native_linux_crc16_v1` HIA
entry and the exact original Linux `crc16` function. It preserves the original
HIA source, its author, the original table, permission notices and the separate
source-only evidence. Native results belong to the complete saved campaign;
this document describes the admission rules and verification performed by the
driver. It does not turn source-model observations into native results.

Full Linux acceptance remains `HOLD`. The component is separate from the
default guest runtime and has no new kernel caller integration claim.

## Two actual interfaces

| Boundary | Actual arguments, in order | Actual result |
| --- | --- | --- |
| HIA | Data pointer, captured byte length as u64, byte count as u64, initial CRC carrier as u64 | Full unsigned 64-bit word |
| Original C | Initial CRC as unsigned short16, data pointer, byte count as LP64 size_t64 | Unsigned short16 |

The HIA export has four physical argument words. The driver checks the
original public ABI limit of six register words and does not change that tool
contract. At the C boundary it uses `ctypes.c_ushort`, `ctypes.c_void_p` and
`ctypes.c_size_t`, with `ctypes.c_ushort` as the return type. The actual Python
return must be an integer from 0 through 65,535; a Boolean, `None`, or wider
integer is rejected. The HIA return is checked as a complete u64 and is never
masked to make it agree with C. Wrong-source wide returns retain every bit.

Only the original C initial-CRC argument is selected to low16 at its real
calling boundary. Both the original full HIA carrier and the actual selected
C argument are recorded. Argument types and return types are inspected before
each invocation. Every call has an attempt event before the FFI transition and
a return event afterwards, including the precise entry, signature and argument
or return value. A skipped C call has `called=False`, `argv=None` and
`value=None`, with no invented FFI events.

The C reference keeps the complete original 256-entry static table and
function. Its dedicated reference helper binds the wrapper, compiler/type
bridge and build procedure; its source lock binds the complete retained
original dependencies and exact extracted regions. The reference verifier
checks the 512 table bytes against the original literals, the local ELF
symbol, and its file-to-virtual-address mapping inside a read-only load
segment. Original C compilation and ELF checks are separate from the HIA
compiler/gate checks. The selected
execution profile is little-endian Linux x86-64 with LP64 `size_t` and a
16-bit unsigned short. No ILP32 execution is claimed.

## One captured readonly owner

Each allocated case has one complete backing owner and one captured byte
view. HIA and C receive independent real allocations, with matching logical
input bytes. Their complete physical spans must be disjoint, including guard
pages where present. Data pointers retain the exact captured offset and need
only byte alignment; the driver does not round or realign the view.

An empty HIA checksum returns low16 of the initial CRC without accessing the
view. A nonempty count must fit the captured extent as a full u64 before any
data load. Refusal returns unsigned `-22` and leaves the complete owner
unchanged. There is no captured-length or byte-count policy cap. Actual C is
called only for admitted real allocated views. Empty allocated views may use
a valid one-past address. Raw-null cases are restricted to HIA no-access
admission or refusal paths and always skip C.

Before and after every call, the driver records the complete owner, caller
prefix and suffix bytes, canaries, allocation generation and actual address
geometry. All of these bytes must remain unchanged, including for wrong
checksum sources. Protected cases run in a separate child process. Their data
mapping is readonly and its complete owner ends at `PROT_NONE`; the saved
report separately counts cases whose actual consumed prefix ends exactly at
that guard. It does not infer that every captured or consumed range touches a
guard merely because its enclosing allocation has guard pages.

This interface has no mutable caller table and no two-view alias relation.
The retained original C table is a static dependency of the reference library.
The driver checks complete ELF identity and loaded executable text before and
after calls; it does not claim an instruction-by-instruction equivalence of
the original lookup implementation and the HIA bit recurrence.

## Retained CRC values and caller changes

The retained sequence keeps each side's real allocation across calls. Its
next before-state must equal that side's previous after-state plus the listed
caller byte assignments. Captured view offsets and lengths may change while
the complete physical owner and allocation generation stay fixed.

HIA and original C maintain separate previous-successful-CRC state. A
`crc_from_previous` step uses its own side's actual successful return. An
admitted empty checksum updates the state using its actual return, while a
metadata refusal and a skipped C call preserve that side's previous value.
The complete before and after states are saved and replayed. Correct resident
sequences can have equal carries throughout; no artificial divergence is
introduced or claimed. Direct HIA/C result equality is required only when
their actual logical input and selected initial CRC agree. Each side is also
checked against its own model inputs.

## Original tools and complete source binding

The build uses the existing qualified ordinary HIA compiler, original prelink
gate and unchanged stack decoder/policy. Every correct and deliberately wrong
module retains its actual source, compiler commands and outputs, ELF data,
ABI proof and complete export stack proof. Compiler attempts are journaled
separately from completed modules so a failed process cannot disappear behind
a completed-module counter.

All local Python dependencies, the non-Python gate/stack inputs, source and
ABI files, original reference inputs, model tests, this document and the
dedicated workflow are included in `source_paths()`. Their complete bytes and
modes are snapshotted before compilation and checked again at build, load,
campaign completion and saved replay. Both CI event filters use that exact
sorted dependency set plus the one pinned compiler-capsule path glob. They do
not use broad `src/**`, `tools/**` or `tests/**` triggers.

The native campaign freshly builds its own original-C pair. Independent
reference preflight builds remain separate historical evidence. Neither a
synthetic transport preflight nor a saved reference verifier is labeled as a
new original-C execution. The correct HIA text and published source-only
campaign are retained without rerunning that earlier campaign to manufacture
new evidence.

## Saved observations and execution audit

The ordinary worker executes the complete ordinary catalog, retained history
and every declared wrong source. The protected worker executes the complete
protected and raw-null catalogs. Reports derive their call and event counts
from the actual complete journals and require every planned row exactly once,
in order, with no missing or trailing observations. Source plans, library
identities, worker command/PID, shared build/reference reports and campaign
local paths are all bound.

Changed-observation controls mutate actual saved records or actual saved FFI
events. They cover full-width HIA returns and metadata, unsigned-short C
returns and their exact type, C argument order, pointer/extent/count/CRC
values, complete-owner bytes and geometry, cross-side overlap, refusal
behavior, loaded-text bindings, retained allocation/caller transitions,
previous-return state and protected/raw boundaries. Each control must really
change the saved bytes and must be rejected. These are separate from compiled
wrong HIA modules, which execute their own safe distinguishing witnesses.

Saved replay uses the unchanged execution audit around complete verification.
The only permitted subprocesses are the original static decoder over the
saved complete executable text: three build verifications per compiled
module. Target loading, HIA/C calls, compilers and guest execution are denied.
Replay records the exact permitted decoder attempts and requires zero denied
attempts in a successful run. Entry guards precede any live invocation-path
inspection, including skipped-C transport.

## Running the pipeline

The workflow restores the pinned compiler capsule, checks the source and
dedicated model/reference tests, then runs these three stages in fresh output
directories:

```sh
/usr/bin/python3 -I -S -B tests/test_linux_crc16_v1_native.py --build \
  --core-compiler /path/to/qualified-tools/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /path/to/qualified-tools/disjoint \
  --output /new/crc16-build

/usr/bin/python3 -I -S -B tests/test_linux_crc16_v1_native.py \
  --run /new/crc16-build/report.json --output /new/crc16-native

/usr/bin/python3 -I -S -B tests/test_linux_crc16_v1_native.py \
  --replay /new/crc16-native/report.json --output /new/crc16-replay
```

CI uploads the complete output tree on success or failure. A published
retention capsule additionally preserves original process captures,
source/reference preflights, preparation history and independent file-only
readbacks. Byte-exact archive reassembly is distinguished from a
fresh-location rerun: saved verification still binds the original runtime and
tool identities unless an actual relocation qualification proves otherwise.
