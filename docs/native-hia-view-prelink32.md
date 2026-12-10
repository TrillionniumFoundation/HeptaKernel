# Native borrowed-view prelink gate for 32 objects

`src/hia_view_prelink32.hepta` is an independent Core HIA program for bundles
containing at most 32 objects. It uses the existing `HIALVS01` envelope and a
separately specified, exact **320-byte** `HIALVO01` output. The original 16 and
24-object gates, their source authors, and their locks remain unchanged inputs
of the new lock. The new lock binds source bytes, emitted native object bytes,
complete native text, the Core compiler, and those preserved predecessors.

The common VFS composition now has 22 objects. Guest packet and staging
providers take it to 24. Several existing guest controls add one or two
providers, and the write-user subject adds another production provider. Those
25 and 26-object compositions exceed the old gate's explicit bound. This
successor provides a separate capacity without changing the old gate's refusal
or silently dropping objects from the link.

## Exact roots and bounded layout

The successor accepts the same read-only input envelope and exact 65,536-byte
mutable workspace. Its output root must be exactly 320 bytes; 256 bytes is a
shape error. Increasing the count alone would corrupt the old workspace: a
32 by 32 dependency matrix extends through the old finished flags. The new
layout therefore moves both the finished flags and the topological order.

| Region | Inclusive start | Exclusive end | Capacity |
| --- | ---: | ---: | --- |
| Header | 0 | 256 | Existing counters |
| Object rows | 256 | 6,400 | 32 × 192 bytes |
| ABI records | 8,192 | 40,960 | 1,024 × 32 bytes |
| Dependency matrix | 40,960 | 41,984 | 32 × 32 bytes |
| Finished flags | 42,000 | 42,032 | 32 bytes |
| Topological order | 42,112 | 42,368 | 32 × 8 bytes |

The output contains the unchanged 32-byte header, at most 256 order bytes,
and at least 32 zero padding bytes. `author_hia_view_prelink32.py` applies
counted changes to the preserved 24-object author: one object bound, exact
output shape and clear extent, two matrix strides, three flag addresses,
and two order addresses. It checks the regions are disjoint before authoring
HIA. The pinned native Core compiler emits the executable instructions.

All other bounds and structural checks remain unchanged: 16 MiB for the whole
envelope, 1 MiB per object, 1,024 total ABI records, 192 records per object,
64 imports and 128 exports per object, and six register words per public
signature. The envelope limit still applies to every 32-object composition.
The exact ELF, sections, padding, symbols, type order, view contract, effects,
duplicate export, unresolved import, dependency cycle, and declared relocation
checks are preserved. Relocations remain declared `R_X86_64_PLT32` call
operands with an `E8` opcode, addend −4, and original zero operand bytes.

Every refusal preserves the complete output. Invalid root shapes, invalid
input lengths, bad envelope headers, and over-capacity counts are rejected
before workspace writes. Object parsing may change workspace on later
refusals. The existing valid, disjoint borrowed-view transport preconditions
still apply; this structural parser does not prove general alias safety.

## Explicit profile interface

`tools/hia_view_prelink32.py::load_gate(directory, core_compiler)` checks the
separate lock and every preserved input. It compiles with an empty `PATH`,
checks the emitted object and text hashes, rejects undefined symbols, and
checks equality of original, linked, and loaded text. Its `gate_call()` uses
the exact 320-byte output and protected-end transport. The constants
`OBJECT_CAPACITY`, `OUTPUT_BYTES`, `WORKSPACE_BYTES`, `SOURCE`, and `LOCK_PATH`
allow consumers to select and bind this profile explicitly.

Consumers should continue to use the original 24-object gate for compositions
of at most 24 objects, select this separately locked successor only for 25–32
objects, and refuse larger compositions. A receipt must identify the selected
profile and its output size. No shared builder is changed by this independent
qualification; consumer integration is a separate verified change.

## Native qualification

```sh
python3 -I -S -B tests/test_hia_view_prelink32.py \
  --root .toolchain/hepta-core-source \
  --compiler-dir .toolchain/link-views-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output build/native-hia-view-prelink32
```

The authoring root must be the clean commit pinned by the views compiler lock.
The test reproduces all three separate gate sources and compiles the new gate
twice with identical bytes. Every object count from 1 through 32 is exercised
with forward, reverse, and deterministic shuffled dependency chains. Counts
1–24 run through both native gates; return codes and the shared 256 output
bytes must agree, and the additional 64 successful output bytes must be zero.
The old gate must still refuse every 25–32 chain before workspace writes, and
the successor must refuse 33 objects before workspace writes.

An independent symbol graph observer checks all dependency edges and unused
output bytes. Additional 32-object fixtures place fan-in, fan-out, mismatched
signatures, duplicate exports, unresolved imports, cycles, and malformed
ELF/ABI/relocation data at the highest object indices. Both profiles run the
existing malformed parser matrix. Separate 32-object bundles exercise exactly
1,024 ABI records and refuse 1,025, including the final descriptor and record.

Every parser call checks the entire read-only input and writable root canaries
with inaccessible pages at each logical end. A separate valid 32-object probe
puts inaccessible pages at the exact start of every root. Child processes
exercise shape and header refusals with inaccessible output/workspace roots,
and inaccessible input when its contents must not be examined.

The test admits and links the same sealed 32-object chain, verifies every
original, relocated, and loaded text byte, and executes six real native
borrowed-view calls, including zero lengths and protected ends. Ten separately
authored and native-compiled broken gates restore the old count or output
shape, overlap the ABI pool/flags/order, shorten the matrix stride or output
clear, postpone the 33-object refusal, skip signature comparison, or accept a wrong call
opcode. Each executes in its own child and must disagree with the oracle.
The parent observes the complete shared roots even if an overlapping layout
reaches a native checked-access trap; the report retains the actual signal
and distinguishes it from a returned rejection. Malformed provider code is
never executed.

The changed capacity bound reaches parsing and returns a false cycle (code 11)
after changing the workspace. Its production baseline returns code 2 without
touching the workspace; the test requires that exact distinction and does not
claim the faulty gate successfully admits 33 objects. The production gate also
executes through the identical child harness before faulting layout controls
are allowed to count as detected. Production and control canary observations
are reported separately.

Repeated `--observed-bundle PATH` arguments bind actual consumer envelopes.
Bundles with at most 24 objects must preserve native profile parity; larger
bundles must be refused by the old gate and admitted by the new one. Source,
compiler, authoring root, and external envelope bytes are rechecked at the end.

The report qualifies this bounded structural gate and the executed native
chain. It does not claim a formal compiler or object provenance proof, general
ownership proof, guest execution, or complete Linux compatibility. Full Linux
acceptance remains **HOLD**.
