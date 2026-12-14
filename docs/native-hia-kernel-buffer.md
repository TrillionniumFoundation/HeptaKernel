# Typed kernel-buffer exports: source draft

This isolated profile supplies the missing public address/length transport for
a borrowed buffer in a kernel subject. Its header is
hepta.hia.program.kernel-buf.v1. The predecessor kernel-seg and Core paths
remain available, including the existing scalar object format. The original
kernel-tlb header remains owned by its original producer. No existing compiler
source, production lock, native gate or operation implementation is edited.

**Status: source authoring and static review only.** The authoring module has
not been run, the generated candidate HIA has not been measured or committed,
and no candidate compiler, subject, ordinary host library or guest has been
executed for this draft. There is no released compiler identity yet.

## Why the existing public ABI is insufficient

The pinned kernel-seg producer inherits the original scalar-only
validate_exports and export_wrapper implementation. Internal Core functions
understand the two words of a readbuf or mutbuf, but the public scalar wrapper
does not accept or transport that pair.

This draft reuses exactly four existing view helper bodies: view_parameter,
view_signature, view_from_register, and view_export_wrapper. Their source-byte
identities are recorded in the draft manifest and future authoring receipt.
The complete views/disjoint overlay is not applied: this component does not
need its external import table, link-call lowering, subview extensions or
scratch layout. Original internal loan/type checks, native call graph checks
and effects propagation remain active.

The source author verifies the three reused project Git blobs before authoring.
It then wraps the existing kernel-seg authoring hook after all 35 original
kernel operations and both selector reads have been installed. Existing token
ids remain stable; only the new profile token is appended. New mode word 208
must be unused by the incoming authoring source and is explicitly zeroed on
each pass inside the existing fully cleared 256-byte header.

## Public contract

Readbuf and mutbuf parameters use an address followed by a byte length in
successive SysV argument registers. Scalars use one register word. The existing
view admission rule permits at most six source parameters and at most six
register words; owned buffers, chains and unit parameters are refused. Results
remain void or one existing scalar, with no borrowed or owned return.

A 32-byte output is written in HIA as a mutbuf parameter plus an explicit
buffer.len == 32 check. There is no mutbuf32 source type and no implicit length
check in the generic public wrapper. The address is not exposed as an ordinary
scalar. This typed interface does not establish allocation, mapping,
disjointness from a live stack, CPL0, or task identity.

The new profile is export-only. It admits no external import syntax or external
relocations. Allocation effects and allocator dependencies are rejected. The
old raw IRET and IRQ entry operations select a special entry ABI; that mode is
rejected for the new public buffer contract and remains unchanged under the
predecessor kernel-seg header. All other existing effect rules and opcode
implementations are retained. This is not a new read-only-opcode capability:
an individual hardware snapshot must separately bind its exact source and
complete text to its declared operation inventory.

The fixture tests/fixtures/kernel_buffer_probe.hepta is ordinary data code.
For exactly 32 bytes it fills the complete root with byte 90 and returns zero.
Other lengths return full-width -22 before any root access. It contains no
hardware operation, import, pointer extraction or allocation. Future calls to
this fixture must use sufficiently allocated ordinary buffers and normal
returns; this draft creates no fault, protected-page or altered-machine-code
probe.

## Independent metadata

The section is .hia.kbuf, with magic HIAKBF01 and contract id 7. The 32-byte
header uses version 1, the export count and record width 320. Each record
retains the existing view format:

| Record bytes | Content |
| --- | --- |
| 0–39 | kind 2, name length, parameter count, result type, declared effect mask |
| 40–167 | sixteen parameter type words, unused words zero |
| 168–295 | 128-byte name area, unused bytes zero |
| 296–319 | symbol index, zero import call count, contract 7 |

The existing scalar link record emitter is reused with only its private helper
name and final contract id changed. Its import-record branch is never selected.
Metadata records and public ELF symbols follow the exact authored export order.
There are no undefined imports and .rela.text is empty.

For the new mode, the existing object writer adds the metadata bytes and eighth
section. For the predecessor mode it emits the existing section names, seven
sections, text, symbols and relocation representation. Full old object equality
is still an independent qualification requirement, not a claim established by
reading this conditional code.

tools/kernel_buffer_contract.py inspects an object against an independently
supplied ordered export signature dictionary. It checks ELF structure, all
record bytes, type/register limits, exact symbol associations, zero imports and
zero relocations. Its linked binding checks the complete unchanged object text
and complete single metadata section. It neither loads nor executes the object.

This section is **not an ordinary .hia.abi record**, does not satisfy or replace
ordinary native gate capacity 24, and has no mixed-profile composition
qualification. A future multi-object use needs its own explicit complete-object
custody and composition contract.

## Authoring API and qualification boundary

The module exposes:

- candidate_source(upstream) -> (wire, shape), matching the existing kernel-seg
  authoring convention. It performs source authoring only.
- reused_helpers() -> (bodies, byte_identities).
- inspect_object(raw, exports=ordered_signatures) in the structural observer;
  each signature is (parameter_codes, result_code, effects, 0).
- linked_binding(raw, linked, exports=ordered_signatures) for one unchanged
  complete object and its metadata.

The optional authoring CLI writes candidate Core/seed HIA and an authoring
receipt. It does not invoke a compiler or create native machine code. The
candidate retains the Core selfhost path, so no separate compiler header is
introduced.

Before qualification, the source author must complete within the unchanged
kernel-seg ceilings: 192 functions, 2,048 blocks, 11,000 instructions, 16,000
relocations, 128 exports, a 2 MiB compiler workspace, and separate 1 MiB source
and output extents. The draft has not measured its final shape and does not
increase these limits.

The next qualification must distinguish four independent claims:

1. Actual source generation and native self-rebuild with exact compiler/input
   custody and unchanged production locks.
2. Complete predecessor object equality for the 35 original operations and
   two selector subjects under the old kernel-seg header, plus retained Core
   behavior.
3. Correct typed register transport, lengths, effects and metadata observed
   using fully allocated normal buffer subjects and normal returns.
4. If separately authorized, the proposed hardware snapshot in its explicitly
   bounded normal startup environment.

The last item is not implemented here. No current-task authority, live TLS
installation, syscall 158 routing, IRQ/NMI nesting, return path or full-runtime
qualification follows from this draft.

## Pinned source provenance

Parent: 255acdad0c90665aed593d09d1b59eef508be33a.

| Input | Exact Git blob |
| --- | --- |
| tools/hia_kernel_segments_overlay.py | bb6f50d3945e1f2e98299c7b6632a0501f57e430 |
| tools/hia_link_views_overlay.py | 3b0ec64518bfa5b52eeb11fd8fafe14bad0728db |
| tools/hia_link_scalar_overlay.py | 6fff5b8c428dc19e03d46b1f9bcfbc885e651275 |
| tests/hia_link_scalar_support.py | def4050e08d9a2b64489d4c39e3739a8f0f7853e |

The upstream kernel author remains pinned to Hepta commit
565ee9bb13c06e6aaf748611747617379b76c4c2. The source draft does not fabricate a
candidate or released compiler hash.
