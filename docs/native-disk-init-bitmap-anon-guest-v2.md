# Native HIA configuration-owned bitmap/anonymous lifecycle

The nineteen-object guest adds the actual HIA
`native_disk_init_bitmap_anon_config` entry between cold-memory handoff and
anonymous initialization. The configuration header is derived and written by
that native object. The observer supplies the actual linked addresses in a
four-word request and records the complete result.

This extends the [eighteen-object lifecycle](native-disk-init-bitmap-anon-guest-v1.md)
with the separately qualified
[configuration owner](native-disk-init-bitmap-anon-config-v1.md). The original
eighteen native objects retain their bytes. The new object is compiled twice
with the qualified disjoint-view compiler, checked for deterministic output,
and included in final machine-code and stack analysis.

## Qualified execution (2026-12-28)

The [complete evidence archive](../validation/native-disk-init-bitmap-anon-guest-v2-20261228/strict-complete-v2-evidence.tar.xz)
retains the new build and its separately recorded eight-boot campaign.
Both pass the default strict reader, which verifies 280 frozen sources,
333 build artifacts and all 19 loaded native bindings before replaying the
saved observations. No historical-image bridge is used for this qualification.

| Memory on each of PC and Q35 | Result | Native records per boot | Full page records per boot |
| --- | --- | ---: | ---: |
| 8 MiB | Cold `-ENOMEM` and preserved phase zero | 2 | 0 |
| 16 MiB | Complete configuration-owned lifecycle | 11 | 32 |
| 32 MiB | Complete configuration-owned lifecycle | 11 | 32 |
| 64 MiB | Complete configuration-owned lifecycle | 11 | 32 |

All eight QEMU processes return 33 with empty stderr. The observations contain
70 native entry records: eight cold calls, fourteen handoff calls, six
configuration calls, six anonymous initializations and thirty-six anonymous
syscall-entry calls. The 192 complete 4 KiB page records cover 786,432 bytes of
physical and virtual readback. The independent reader rejects all 300 semantic
corruption controls.

The full replay is recorded as
`bitmap-anon-config-lifecycle-replay-v2-complete.json`, SHA-256
`04b29ceba172556e5ddc6b0c62e1d6d5b0cc7917604fee6e2c744d992d6fd8af`.
Its separate summary identifies the 44 original execution evidence files and
the complete new build. The current build report has SHA-256
`aaf89a685a4d132f8053e9b46ce30031d4fc8dcae9366cceaecae9a88cbdda48`;
the new eight-boot execution report has SHA-256
`537fbda1c67e64fb08a19efadb3fef8c9d601b702f50668937148a7eabcd6538`.

The qualified ELF32 is 526,756 bytes with SHA-256
`dbc6d7bf5ee2781b308a41fad039713ec77d0e97fc89b9f03cd8deb9d5e62829`.

## Configuration transition

The native entry receives three bounded roots: the actual 77,920-byte cold
state, a separate read-only 8-byte phase, and a read-only 32-byte request.
The request contains the linked state address, original PML4 address, aligned
kernel end and protocol version one.

On the successful cold path, the handoff has produced phase one, the receipt
`[1, 0, 1, 0]`, and two empty context intervals. The configuration owner
validates those inputs and image geometry, then writes exactly the 256-byte
header at state offset 12,288. The live allocator, cold receipt, remaining
state, page-table roots, phase and request retain their prior values.
Anonymous initialization consumes that actual output.

The former 32-word assembly header template and its copy into the context
are absent. The observer's request-copy instructions preserve before/after
evidence; they do not initialize the anonymous header.

| Native entry sequence after a successful cold start | Recorded operation |
| --- | --- |
| Cold memory startup | Real discovery, reservation and bitmap allocation |
| Handoff | Retain the live allocator and establish phase one |
| Configuration | Derive and write the anonymous header in HIA |
| Anonymous initialization | Initialize ownership, mapping and shadow state |
| Repeated handoff | Reject the active phase while preserving state |
| Six anonymous requests | Map three pages, protect read-only, restore write access, unmap the middle page, reuse it, unmap all |

The 8 MiB paths stop after the original cold failure and its propagated
handoff result. They do not call the configuration entry.

## Complete configuration observations

The new trace starts with `HKANON02`. Its ten original lifecycle records and
page observations keep their existing formats. A separate `HKCONF01` record
occurs exactly between the first handoff and anonymous initialization on a
successful cold path. Its index is two and its kind is ten, distinct from the
original initialization record at index two.

| Configuration field | Captured bytes |
| --- | ---: |
| Index, kind, full-width status, phase before and after | 40 |
| Complete state before and after | 155,840 |
| Six original page-table pages before and after | 49,152 |
| State, phase and stack guards before and after | 96 |
| Complete request before and after | 64 |
| Request guards before and after | 32 |

The independent reader checks full-state continuity from handoff to
configuration to initialization. Only the canonical 256-byte header may
change. The expected request and header are derived independently from final
ELF geometry. Request and guard words remain unchanged. The page-table
comparison retains its narrowly defined hardware accessed/dirty allowance.

After checking configuration, the reader projects the unchanged lifecycle
records into the retained v1 data-only oracle. It verifies the original cold
and anonymous transitions, ownership, permissions, complete physical/virtual
page contents, and zeroed reuse. The inherited cold-scratch qualification
boundary remains explicit: the complete 61,504-byte memory-start result,
receipt and canonical mirrors are compared; private boot scratch outside the
defined results retains its unverified flag. Configuration preservation checks
span the full 77,920-byte state.

Saved-data replay runs no compiler, subject entry, privileged instruction or
additional guest.

## Final machine binding

The build preserves its eighteen-object baseline receipt and copies each
object with its original role and bytes. A nineteenth role, `configuration`,
names the new HIA object. All native text must match the final ELF after
exactly the declared call relocations. ELF conversion preserves allocated
sections and HIA metadata, and actual loaded segment contents are checked.

The request and both guards are bound to their exact final read-only ELF
section bytes. The addresses match state, PML4 and kernel-end symbols and
remain disjoint from state, phase, original table roots and stack. These are
placement and observed-preservation checks, not hardware write-fault probes.

Eight explicit source transformations describe the complete observer
extension. The source gate reverses them and requires the entire result to
equal the retained v1 assembly, covering all unchanged transport, page-table
initialization and lifecycle observation code.

The final native graph requires at most 76,432 bytes under the repository's
stack policy. Configuration itself requires 19,408 bytes. Both fit within
the guarded 262,144-byte stack. Six direct observer call sites contribute
no additional stack debt.

## Recovery and historical execution boundary

The first local build environment was lost after an earlier eight-boot
campaign. Its real ELF32, build report, runner and complete execution records
survived on the execution host. The historical 333-file build artifact
directory remains unavailable. Seven candidate source files were recovered
exactly against the original build's source hashes; the updated builder,
Make dependency checks and independent reader have separate current identities.

A complete new build reproduced all nineteen HIA object hashes, the observer
object hash, all loaded native bytes and the allocated/HIA sections. The
complete ELF files differ in symbol/string-table metadata and the file offset
of the zero-file-length BSS segment. The strict literal-image bridge rejected
that difference and remains unchanged.

The qualified campaign above therefore consists of eight new executions of
the complete recovered build and its exact image identity. The earlier
eight executions remain separate historical evidence. They receive no credit
toward this new matrix, and the missing historical artifact directory is not
represented as recovered.

## Reproduction

Use a fresh absolute output directory:

```sh
make -j4 -f tools/disk_init_bitmap_anon_guest_v2.mk \
  HIA_ANON_GUEST_ROOT=/absolute/fresh/bitmap-anon-guest-v2
```

The dependency order is source validation, qualified compiler restoration,
the eighteen-object build, the nineteen-object build, eight new QEMU
executions, and independent v2 semantic replay. Building the retained graph
does not run its older guest or credit older execution reports toward this
matrix. The new runner saves its complete source before execution.

The workflow `.github/workflows/hia-disk-init-bitmap-anon-guest-v2.yml`
retains complete builds, command declarations, process results, raw and
compressed output, runner source and replay output. A read-only source check:

```sh
make -f tools/disk_init_bitmap_anon_guest_v2.mk \
  check-bitmap-anon-guest-v2-source
```

## Qualification boundary

The guest runs on one BSP at CPL0 with maskable interrupts disabled. It
executes the real privileged publication and zeroing terminals, and calls
the named anonymous syscall entry directly. CPL3 syscall instruction paths,
hardware permission faults, SMP ownership and default-runtime adoption remain
separate work. Architecture and serial observation remain assembly.

The broader Linux acceptance inventory is unchanged. Default-runtime
installation remains false and full Linux acceptance remains `HOLD`.
