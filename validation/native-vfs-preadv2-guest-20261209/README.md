# Native positional-vector-v2 guest qualification — 2026-12-09

**PASS: eight actual PC/Q35 guest runs completed with the required outcomes.**
Production `preadv2`/`pwritev2` passes on both boards. Three separately compiled,
normally returning wrong implementations are detected on both boards at the
exact CPL3 `UD2` instruction. The same 3,754-byte ELF executes successfully on
actual Linux **6.18.64**.

Full Linux acceptance remains **HOLD**. This qualification covers the stable
4,096-byte user window, exclusive eight-FD/eight-OFD graph and two bounded RAM
inodes. It does not establish general faultable CPL0 copying, arbitrary mappings,
concurrent publication, persistent storage, or the unsupported RWF capabilities.

## Actual completed execution

| Variant | PC | Q35 | Raw captures per board | Common routes per board | V2 / retained-vector calls per board |
| --- | --- | --- | ---: | ---: | ---: |
| Production | PASS | PASS | 73 | 66 | 20 / 3 |
| Wrong successful result | DETECTED | DETECTED | 45 | 39 | 7 / 0 |
| Half user scatter | DETECTED | DETECTED | 45 | 39 | 7 / 0 |
| Flags read from R8 | DETECTED | DETECTED | 45 | 39 | 7 / 0 |

The positive pair contributes **146 captures, 132 common routes, 40 v2 calls and
six retained-vector calls**. The complete final campaign contributes **416
captures, 366 routes, 82 v2 calls, six retained-vector calls and eight actual
file-exec publications**. Its 366 routes yield **1,464** immediate packet,
stage-in, dispatch and stage-out observations. Earlier incomplete campaigns
are excluded from these acceptance totals.

All four linked bundles have exactly **24 HIA objects**. Controls replace one
adapter under the same export; they are linked for the entire execution, while
the workload reaches that adapter only after exec. No object limit or source
bound is raised. Exact sealed objects are admitted and then consumed by the
linker; complete loaded executable bytes and cross-object bindings are checked.

The independent model freezes every 224-byte request, 33,288-byte arena,
4,096-byte user page and 9,024-byte state before QEMU execution. Canonical and
user semantics come from an independent Python object/vector model. Private
scratch comes from Python composition of separately Core-compiled providers,
including the selected new RWF owner; that composition is not claimed to be an
independent implementation of the provider algorithms. The old vector routes
receive exact 33,264/33,272 child views, and their remaining 24/16 arena bytes
are included in the full-buffer comparison. Both user staging calls retain the
exact 4,192-byte ABI; immediate guards and the execution pin suffix are checked.

All three controls first disagree at **phase 44** and reach user RIP
**`0x400dd0`**, vector 6, error 0, CPL3, CS `0x43`, SS `0x3b`, RSP `0x602000`.
The result control returns 3 instead of 4 with correct user and canonical state.
The scatter control returns 4 but misses exactly user offsets 2048, 2049, 2560
and 2561. The R8 control returns `EOPNOTSUPP` after reading the wrong flag word,
with the refusal's independently predicted scratch and unchanged canonical
state. A timeout, kernel exception, or Python assertion is not counted as a
detected implementation control.

The user program checks current-position `-1` semantics, alias and independent
cursors, explicit offsets, APPEND/NOAPPEND without storing OFD flag changes,
R9 low-32 interpretation with raw high bits preserved, ignored R8 `pos_h`,
error ordering, overlapping read buffers, positive prefix reads, high count
bits, and old `preadv`/`pwritev`/`readv` after v2 operations. The final beta file
is `58594747595a2100000021` (`XYGGYZ!\0\0\0!`), and alpha remains the exact
executed ELF. This is not a claim that the fixed Linux source version was booted.

## Complete originals and failed attempts

The four archives retain **10,329 original files totaling
392,699,497 uncompressed bytes**. Each archive is below
5 MiB. Every member has been reopened and checked against the path, byte count,
permission mode and SHA-256 in `artifact-index.json`; every member must be a
regular file. The final archive separately retains all **272 frozen original
inputs**, alongside the derived workspace, complete source changes, native
compile outputs, prelink/link receipts, exact ELF files, raw capture/stage
streams, QEMU traces, serial logs, process metadata, full independent root
streams, Linux results and both final reports.

| Archive | Bytes | Original files | SHA-256 |
| --- | ---: | ---: | --- |
| final-r3.tar.xz | 4594140 | 2802 | `2b9fbc4ac31950d02d88e36bddf26fed8223dd91748365edb111253252e5af79` |
| failed-control-r2.tar.xz | 3427428 | 2432 | `55b29aca6ed80c92f6242eeb220a0a6719b419cfc75424d0542739590012d77b` |
| failed-bios-r1.tar.xz | 2858836 | 2377 | `e00414f396f1b99b26d1b11861fd569f60728d10c30ee96eb1aa7fd57ac38d12` |
| elf-drafts-and-linux.tar.xz | 3246816 | 2718 | `87f3f58d61477aee95b6266463588cc5ace7d8ef5334938da1556825d4c4b169` |

`failed-bios-r1.tar.xz` retains the real missing-`bios-256k.bin` failure after
successful native build. `failed-control-r2.tar.xz` retains the later campaign
that passed four guest runs and then refused an ambiguous mutation needle;
that run has no complete-campaign acceptance credit. The final exact
`scatter_user`-block mutation retains the same production source.

`elf-drafts-and-linux.tar.xz` preserves the original over-limit compiled draft
and the corrected ELF/Linux check. The first draft has 3,930 text bytes and
would construct a 4,106-byte payload, exceeding the unchanged 3,840-byte bound;
its payload constructor refused before emitting a user image. The loose
`elf-limit-reproduction.*` files contain a new actual reproduction against that
unchanged retained ELF, explicitly labeled as a new reproduction rather than
its original process log.

| Qualified item | SHA-256 |
| --- | --- |
| Complete final outer report | `af60981628f6ff7710f41055ff0d9bdf66b45867352f1ec321f9647a55a5d705` |
| Identical Linux/guest user ELF | `ed628b1db88ef42393032debe15035aca8262176018abfe73b983508c45f5529` |
| Guest driver | `f811af1d6e3f234c8b93e21fb4b6162c46ef9e3d354a7daf7cdd436f8157a1e5` |
| Common router source | `f2ec936c5a7313303e82585a236953c82d31f4b605b76141b483c5d44fb4d5ea` |
| Common builder source | `978d7e93d3bf47940bf7dc345c05634220851a0b45c5e44e517208d31564168e` |

Reopen and verify every archive directly without extracting it:

```sh
python -I -S -B validation/native-vfs-preadv2-guest-20261209/verify-archive.py
```

The [implementation and reproduction document](../../docs/native-vfs-preadv2-guest.md)
contains the precise scope and command. Existing bootstrap/observation assembly
and bounded-copy assumptions remain part of the guest environment.
