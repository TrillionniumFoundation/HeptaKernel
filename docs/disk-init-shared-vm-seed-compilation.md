# Shared VM pre-init seed: original-producer compilation

The frozen pre-init seed has passed two complete compilations by the original
locked link-views compiler, followed by one static link. Both compiler outputs
are identical in every byte. The linked image preserves the complete original
text and metadata. No seed entry, generated object, linked library, prelink
entry or guest was loaded or executed.

This is a local compile-only receipt. It is not a CI run, an execution-semantics
test, a native admission-gate result, a stack proof or runtime activation.
The five original seed source/ABI/author/conditional-proof/document files are
unchanged; the source component was published at integration commit `5372d42`.

## Fixed source and adapter

| Input | Bytes | Git blob |
| --- | ---: | --- |
| `src/disk_init_shared_vm_seed.hepta` | 54706 | `55575752a972bad512dfb0aec52dc80260ca6d60` |
| `compatibility/disk-init-shared-vm-seed-abi.json` | 16619 | `5c0196869bb4c6440c5cbe38f9187684728dcc77` |
| `tools/check_disk_init_shared_vm_seed_compile.py` | 28772 | `049afb9dfc674a592e9add528c6baaae80519a18` |
| Unchanged views utility core | 24561 | `42d654f749dea80cf8b0516838dc45495df65a36` |
| Unchanged scalar utility core | 29153 | `038dbfc4f29edbac9016a25a4f3d798b3ed589d7` |

The source SHA256 is
`386827d27d1348e06662ff5b9ba66661fe0471d503868f9e34a78b8aaee56e8b`.
The adapter SHA256 is
`c3433aefb8c0ed1d56d49ee6386e1737cfecf7484b3b0ee5142b491cae77cd5a`.

The seed's mixed signature is fixed as
`readbuf, mutbuf, u64 -> u32`: two two-word views plus one scalar, totaling
five machine words. The existing general views utility descriptor accepts
different fixed all-view signatures. This adapter does not fabricate such a
descriptor or weaken that guard. It uses independently fixed canonical object
and linked-image checks for the seed's actual signature, while reusing the
unchanged identity, snapshot, ELF parsing and command-stream helpers.

The adapter reads each utility source once, verifies its complete bytes and
executes those verified Python bytes directly. It does not depend on cached
Python bytecode. Those Python utilities inspect and retain files; they do not
load or call the HIA component. The original bootstrap module is not imported
or invoked. Its historical qualification report, four compiler binaries and
the original seed/self source pair are instead checked directly.

An independent read-only adapter review is retained as Git blob
`129f81a3cd6f7d06494e2e5ca6a77e95e989e8c0`. That reviewer inspected the source,
fixed signature, full metadata/text checks, original compiler qualification,
output custody and failure paths. The review is separate from the actual
compiler run.

## Three actual child processes

The compiler is the unchanged 810457-byte link-views binary with SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
Its `compiler-rebuilt-2` copy was the only compiler copy invoked. The other
three identical binaries and the complete historical compiler directory were
read and retained as evidence.

The adapter was run through isolated Python with `-I -S -B`. The three child
commands, including their exact argv, working directory, environments,
stdin identities, exit codes and separate stdout/stderr identities, are in
the unmodified original report.

| Child process | Input | Exit | stdout | stderr |
| --- | --- | ---: | ---: | ---: |
| Original compiler, first call | complete 54706-byte source; `PATH` empty | 0 | 39536 bytes | 0 bytes |
| Original compiler, second call | same complete source; `PATH` empty | 0 | 39536 bytes | 0 bytes |
| Static GNU linker | original object; `PATH` empty, `LC_ALL=C` | 0 | 0 bytes | 0 bytes |

The two complete stdout files equal `original.o`. The static linker uses
`-shared --no-undefined -Bsymbolic -z noexecstack -e 0`, with only the original
object as input. The original object and linked image are retained with mode
0600. Their non-executable file modes complement the explicit zero-loading
scope; they are not a substitute for it.

No failure or additional compilation occurred in this compile attempt.
The earlier source-authoring lineage-anchor refusal remains in the separate
source-delivery history and is not relabeled as a compiler invocation.

## Original object and complete static binding

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| `original.o` | 39536 | `6f628d64649250aa43feb1786d860dceaeb33649d8edfe471a9eddf85e94a2d5` |
| `analysis.elf` | 50416 | `605a08edc766b80dbcc1964728d80b1721be7ecdd3a4b6adb32d66488bb5c280` |
| Complete original `.text` | 38431 | `4905f4d2cf11afeef0eac519510665c3a8aa10c016190ba783ee40ea71401348` |
| Complete `.hia.abi` | 352 | `4a6a9cdaec9307244de318b4357cc84656bacb8b8433e435f535ec9378c1c143` |

The original object's Git blob identity is
`13ceceffa442680fb84aed0a0da7feb6cdc942f9`; the linked image's identity is
`cdccb322d63fab687d840fb0e182683a3bfe622a`.

The canonical little-endian ELF64 relocatable object has one export,
`native_disk_init_shared_vm_seed`, no imports and no external relocations.
Its export begins at text offset 38340 and occupies the final 91 bytes.
The full canonical section, string, symbol, padding and metadata layout is
checked, rather than only a selected entry span.

The observed `HIALVW01` metadata has version 1, one 320-byte record and a
32-byte header. The record is kind 2, parameter IDs `[6,7,1]`, result ID 3,
effects 14, symbol index 2, zero external call sites and contract word 1.
The five-word count is checked from those actual parameter types. The 114
private source calls are internal to the object; they are not external
metadata call-site records.

The linked ET_DYN image has entry address zero, no undefined symbols or
external runtime dependencies and a non-executable stack. All 38431 original
text bytes and all 352 metadata bytes remain identical. The permitted text
relocation-change count is zero. This is static byte binding, not a proof
that the generated instructions implement the source on all executions.

## Raw evidence and custody

The original report is retained without JSON reserialization:

* Path: `/tmp/heptakernel-8180/results/shared-vm-seed-compile-v1/report.json`
* Bytes: 97144
* SHA256: `e8077a409b3412e7642a5c89f4a8abdb2cdd1587828c1d97755b0ed33bf3f7bc`
* Git blob: `a5c5b8da15f241dc1630867ca167406e8121072a`

Its complete inventories contain 23 source inputs, 43 historical compiler
files, three tool identities and 77 output artifacts excluding the root
self-report. Source/compiler/tool snapshots are included among those 77
artifacts. Every recorded size, SHA256, Git blob identity and file mode was
independently reread after completion. The exact build and compiler file
sets were also checked; nested compiler `report.json` files are retained.

The archive includes all 77 artifacts, the original root report, the complete
readback receipt, the actual adapter combined-output capture and the
independent adapter review. Its 81 members are compared in full against the
retained original files after writing, and the whole archive is reread.
The outer exec tool combined stdout/stderr; this package does not invent a
separate empty outer-adapter stderr record. Each of the three child processes
does have its own complete separate streams in the original report.

Binary transports, archive identities, complete remote byte-readback status
and the exact deliverable paths are recorded in the delivery manifest.
Archiving and base64 transport operate on the original byte strings and do
not deserialize or rewrite the binary object, linked image or original
report. They perform zero additional compiler, linker or subject calls.

## Remaining qualification boundary

The seed still only prepares its v2 configuration and accepted ELF ranges.
A zero return has not been observed here, and even an eventual zero return
would not initialize PMM metadata, either live page book, brk state or the
publication/global-epoch record. Those remain the responsibility of the
separately qualified shared initialization path and its actual providers.

This receipt does not supply current-task/MM identity, an authoritative
process limit, a lock or lifetime pin, physical zeroing/publication evidence,
coherent usercopy, native trap behavior, enclosing caller stack bounds or
architectural return qualification. It does not connect any new runtime
route. Default activation remains off and full Linux acceptance remains
**HOLD**.
