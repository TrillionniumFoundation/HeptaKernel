# Native borrowed-view prelink gate for 24 objects

`src/hia_view_prelink24.hepta` is a separate, ordinary Core HIA program. It admits
up to 24 objects in the existing `HIALVS01` envelope and returns the existing
256-byte `HIALVO01` result. The original 16-object gate, its source generator,
and its compiler locks remain unchanged. The new source, native object, complete
native text, and original inputs are pinned by
`compatibility/hia-view-prelink24-lock.json`.

The unified VFS bundle grew to 14 objects when legacy `open` and `close_range`
were added. Its native guest transport adds packet and staging objects. Existing
guest mutation controls append one or two more providers, taking those bundles
to 17 or 18 objects. The old gate correctly refuses that count with code 2;
therefore a separately qualified larger gate is needed to run those controls.

## Workspace layout

Changing only the old count bound would be incorrect: its 192-byte object rows
eventually overlap the ABI record pool at offset 4096. This gate moves the pool
to 8192 and expands both dependency-matrix strides to 24. The caller still
supplies exactly 65,536 mutable workspace bytes.

| Region | Inclusive start | Exclusive end | Capacity |
| --- | ---: | ---: | --- |
| Header | 0 | 256 | Existing counters |
| Object rows | 256 | 4,864 | 24 × 192 bytes |
| ABI records | 8,192 | 40,960 | 1,024 × 32 bytes |
| Dependency matrix | 40,960 | 41,536 | 24 × 24 bytes |
| Finished flags | 41,900 | 41,924 | 24 bytes |
| Topological order | 42,000 | 42,192 | 24 × 8 bytes |

The result uses 32 header bytes and at most 192 order bytes. Its remaining 32
bytes are zero. The authoring tool asserts disjoint workspace regions and an
output bound before emitting HIA. It derives the new program from the exact
original authoring program using counted replacements: one capacity check,
ten ABI pool address sites, and two matrix strides. Python authors HIA; the
locked native Core compiler emits every instruction in the executable gate.

All other limits remain in place: a 16 MiB total envelope, 1 MiB per object,
1,024 total ABI records, 192 records per object, 64 imports and 128 exports per
object, and at most six SysV register words per public signature. A 24-object
envelope must also satisfy the total-byte limit.

## Preserved admission checks

The source keeps the original exact ELF and section layout checks, section
padding checks, symbol and name checks, ordered parameter and result types,
borrowed-view contract, effects equality, import resolution, duplicate-export
refusal, and dependency-cycle refusal. Its relocation policy still admits only
the declared `R_X86_64_PLT32` call operands with addend −4, an `E8` opcode,
zero original operand bytes, valid symbol references, ordered nonoverlapping
sites, and matching metadata call counts.

Every refused input preserves all caller output bytes. Workspace contents may
change while parsing a refused object. Shape and over-capacity refusals occur
before workspace writes. Every public buffer must satisfy the original valid,
disjoint borrowed-view transport preconditions.

`tools/hia_view_prelink24.py::load_gate(directory, core_compiler)` checks the
separate lock and preserved original inputs, compiles with an empty `PATH`,
then checks the emitted object and full text identities. The existing native
loader proves original, linked, and loaded text equality and no undefined
symbols. The module exports `SOURCE` and `LOCK_PATH` so consumers can include
both in their frozen input manifests. Consumers choose this gate explicitly;
other profile builders continue to use the original gate.

## Qualification

Run the dedicated qualification against the pinned authoring repository, native
views compiler, and Core compiler:

```sh
python3 -I -S -B tests/test_hia_view_prelink24.py \
  --root .toolchain/hepta \
  --compiler-dir .toolchain/link-views-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output build/native-hia-view-prelink24
```

The optional repeated `--observed-bundle PATH` argument records an existing
17–24 object envelope as a regression. It requires the original gate to refuse
the exact bytes and the new gate to admit them. The Make fragment exposes the
equivalent `test-native-hia-view-prelink24` target.

The qualification reproduces both original and new HIA sources, compiles the
new gate twice with identical bytes, and exercises native object chains of 1,
2, 16, 17, 18, 23, and 24 objects in forward, reverse, and shuffled order. An
independent symbol graph observer checks every returned provider-before-user
relationship and every unused output byte. The 25-object case is refused before
workspace writes. Separate 24-object fixtures exercise exactly 1,024 ABI records
and refuse 1,025.

An actual 24-object chain is admitted and linked from the same sealed Linux
memfds. Every original and relocated text byte is checked, and the final native
caller executes six typed-view cases, including zero lengths and views ending
at inaccessible pages. All copied data, filled data, caller buffers, and
mapping canaries are checked. Parser calls also use read-only input and
inaccessible pages at the exact end of all three logical buffers.

The original malformed-input matrix remains exercised. Additional cases put
the dependency, bad signature/effects, duplicate export, unresolved import,
cycle, and malformed ELF/ABI/relocation at object indices 22 and 23. Five
source-authored, native-compiled broken gates test restored capacity 16,
overlapping ABI storage, a 16-byte dependency stride, skipped signature
matching, and a wrong accepted call opcode. These controls must disagree with
the independent oracle; malformed provider code is never executed.

This qualifies a bounded structural admission program and its intended larger
bundles. It does not establish compiler correctness, object provenance, general
ownership correctness, or complete Linux compatibility. Full Linux acceptance
remains **HOLD**.
