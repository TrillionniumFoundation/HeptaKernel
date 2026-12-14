# Native HIA anonymous-init caller profile

The anonymous-memory initializer has a real privileged transitive call:
native_disk_init_anon_init reaches the existing publication terminal. A
coordinator that calls it must retain the privilege effect. Ordinary disjoint
borrowed views cannot express that call, and the existing VM and user-view
profiles have different exact privileged import allowlists.

This isolated profile admits that one existing initializer. It adds no raw
hardware operations and does not change any existing compiler source, lock,
instruction capacity or ordinary linker gate.

## First native qualification

Candidate [run 49197875203](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49197875203)
passed at source commit 62b3778082e10aefee0aa1e3a15eb4e44e9e0c63.
Its [CI receipt](../validation/native-hia-anoncall-candidate-20261213.json)
binds the exact generated lock and retained artifact. Four 880,186-byte native
compiler images were identical; all 85 source refusals, eight capacity refusals
and 33 structural mutation controls passed. Six old-profile object fixtures
were byte-identical. Sixteen arithmetic transport calls add zero privileged
initializer calls and zero guests.

The exact 57,739-byte generated lock is committed here with SHA-256
aafaee84b1a9e4a7a5563a53c70d785ba025df04f554de03ba1c8728b46e41e8.
The candidate run itself reported released:false. Consumers still require the
same compiler and qualification to reproduce that lock in released mode.

The subsequent [released run 49198924672](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49198924672)
reproduced the exact lock and compiler with released:true, then passed the
[107-call coordinator host campaign](native-disk-init-anon-start-host.md).
Its original privileged-provider calls and guest executions remained zero.

## Exact interface

| Property | Value |
| --- | --- |
| Payload header | hepta.hia.program.anoncall.v1 selfhost_elf |
| Compiler source header | hepta.hia.anoncall-compiler.v1 selfhost_exec |
| Metadata section | .hia.aabi |
| Metadata magic | HIAACW01 |
| Metadata contract | 5 |
| Privileged import | native_disk_init_anon_init |
| Parameters | readbuf, readbuf, mutbuf |
| Parameter type IDs | 6, 6, 7 |
| Result | u64, type ID 1 |
| Effects | privilege, read, write, trap; mask 30 |
| Register words | Six: three pointer/length pairs |
| Payload instruction limit | 8,192 |
| New compiler source instruction limit | 10,240 |

The complete name, arity, parameter types, result and effects are checked by
the native compiler before it emits an object. Unknown privileged names are
refused, including the existing VM publication/zero and user-copy/frame
terminals. Removing privilege from the import or a transitive caller is also
refused. Ordinary imports remain subject to the existing nonprivileged effect
and borrowed-view rules.

The source-authoring wrapper reuses the unchanged VM overlay and substitutes
only this profile's constants and exact initializer allowlist. Its explicit
contract-emission substitution is required because the reused emitter spells
contract three literally. The new output has contract five; the old VM and
user-view outputs remain byte-identical to their released locks.

## Native construction and release boundary

The bootstrap starts from the released native kernel compiler and pinned
Hepta source. It creates an isolated compiler-source bridge, checks its native
successor is byte-identical, then builds the full compiler four times with
three native successor rebuilds. All native compiler processes run with an
empty PATH. Python authors HIA source and observes outputs; it does not emit
machine instructions.

The bridge admits the new bounded compiler-source header and has no anoncall
payload mode or privileged import support. Existing payload limits remain
8,192 and the older compiler-source profiles remain limited to 10,000.
Qualification checks each admitted boundary and its first refused successor.

The lock lives at compatibility/hia-anoncall/toolchain-lock.json. Keeping it
inside its own directory avoids expanding the older root-level toolchain-lock
glob. The bootstrap snapshots and rereads its static local source closure,
all sixteen existing root-level compiler locks, the released compiler
executables, upstream authoring identity and every retained output.

Before the new lock exists, --candidate writes a proposed lock only into the
build output after actual native construction and qualification pass. It does
not make that compiler a released producer. The workflow logs the exact
candidate JSON and its SHA-256 and uploads the complete build directories.
Once that generated lock is committed, the same workflow requires exact
released-mode reproduction.

Consumers must call bootstrap_hia_anoncall.validate_compiler and use the
validated compiler-rebuilt-2. The validator refuses a candidate-only report
and rereads all four native images, both bridge images, their authored sources,
the probe object, source snapshots and artifact hashes against the release
lock. No compiler digest is predicted or supplied by an authoring step.

## Qualification boundary

The native source campaign covers wrong profiles, executable payloads, unknown
and same-length privileged names, every missing required import/caller effect,
parameter and result changes, invalid arity, scalar-address substitution,
duplicate privilege, allocation/atomic effects, raw hardware operations,
ordinary transitive proxies, and the existing disjoint-loan refusal campaign.
Both released VM and user-view compilers must refuse the new payload.

The positive host probe uses a harmless native arithmetic double named as the
initializer and an unchanged ordinary copy provider. It checks all six scalar
ABI words, explicit high bits in the u64 result, complete roots, guard bytes,
effect-order equivalence and deterministic native output. This is transport
evidence. No actual privileged initializer or publication body is loaded into
the host process; guest execution and physical ownership are outside this
compiler campaign.

A separate structural observer compares every metadata, symbol and relocation
field with independently authored expected signatures. Its mutation campaign
must reject altered records and relocation addends. Linked-object binding
requires all original metadata and native text to survive, allowing only the
declared direct-call relocations. This observer does not turn privileged
records into ordinary .hia.abi.

The unchanged capacity-24 ordinary native prelink gate must still accept its
ordinary control and reject both the new privileged probe and a new-format
object without imports, preserving the refusal output bytes. There is no
claim of a general mixed-profile native gate.

## Runtime responsibility

The subsequent anonymous-init coordinator must independently bind the original
provider object and its entire dependency closure, bounded system-context
views, physical ownership, caller text, privileged publication, full return
status and runtime stack path. Passing this compiler qualification alone does
not establish those runtime properties or full Linux acceptance.
