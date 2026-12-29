# Native Linux string copy and concatenation

`src/linux_string_copy_v1.hepta` implements the pinned Linux definitions of
`strcpy`, `stpcpy`, `strcat` and `strncat` using a shared closed HIA owner.
The owner performs source/destination scans, complete capacity admission,
byte copying and the final NUL store.

| HIA export | Destination-relative result | Native calls | Required stack |
| --- | --- | ---: | ---: |
| `native_linux_strcpy_v1` | 0 | 2,082 | 13,504 |
| `native_linux_stpcpy_v1` | New NUL offset | 2,082 | 13,504 |
| `native_linux_strcat_v1` | 0 | 2,082 | 13,504 |
| `native_linux_strncat_v1` | 0 | 9,837 | 13,840 |

## Memory contract

Arguments are `(source:readbuf, destination:mutbuf)` with `count:u64` added
for `strncat`. Views have stable, accessible, disjoint ordinary memory for
one synchronous call; the destination is exclusively owned. All nonzero
work first admits both extents below or equal to `INT64_MAX`. The owner
checks every scan index before loading and admits the entire destination
write span before its first store. A missing required terminator or an
insufficient destination returns sign-extended `-256` and preserves the
complete destination. Successful copies preserve all bytes after the new
NUL and every byte before the append point.

`strncat` uses the complete 64-bit count to bound source non-NUL characters.
When count is nonzero it writes a final NUL, including when exactly count
nonzero bytes are available without a source terminator. Count zero returns
zero before inspecting either view, matching the pinned Linux early return.
The remaining three functions require a source NUL within the declared view.
Concatenation additionally requires the existing destination NUL.

These ordinary borrowed views require source stability and destination
ownership from their caller. Overlap, concurrent mutation and MMIO are not
part of this ABI.

## Actual execution and replay

The [complete retained evidence](../validation/native-linux-string-copy-v1-20261228/README.md)
selects `/tmp/hk333-string-copy-recovered-r1`. It contains **16,083 ordinary
HIA calls**, **8,569 exact Linux C comparisons**, **850 protected mapping
calls**, and **32 inaccessible-pointer shape/no-access calls**. The catalog
covers every nonzero byte value, embedded and missing NULs, every alignment
modulo eight, exact and insufficient capacities, full-width counts including
`2^32`, `2^63` and `UINT64_MAX`, and buffers through 65,536 bytes.

The native object is compiled twice with byte-identical results, admitted
by the native prelink gate and bound to the complete linked and loaded text.
It has 6,243 bytes of HIA text and 1,312 bytes of ABI metadata, with no imports
or external relocations. The unchanged `3 × (body + 8) + 4096` policy fits
all four complete call paths within the existing 65,536-byte stack capacity.

The independent C library compiles the four exact definitions from the
complete locked Linux `lib/string.c`, commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, with compiler builtin substitution
disabled. C pointer results are observed as destination-relative offsets.
Both C and HIA full backing allocations and guards are retained in the
journal. Inputs invalid for unbounded C exercise only HIA admission.
Protected source mappings are read-only, and every logical end abuts a real
`PROT_NONE` page. Complete mapping identities and payloads are saved.

Four deliberately incorrect HIA implementations are each compiled twice and
called once: wrong `stpcpy` return, missing NUL, overwritten append prefix,
and truncated 64-bit count. The independent reader predicts each wrong
return and complete destination, in addition to checking that it differs
from the correct result. These four calls remain separate from production.

Saved replay reconstructs every complete ordinary, C, protected and mutant
observation, checks original source/object identities, and recomputes stack
bounds from ELF text. Twenty replay tests reject changed totals, scope,
reference identity, mutant data and rehashed journal content. Replay loads
no subject library, compiles no HIA and adds no native execution credit.

## Reproduction

```sh
make -f tools/linux_string_copy_v1.mk test-linux-string-copy-v1-native \
  HIA_PRIMITIVES_CORE_COMPILER=/absolute/tools/core/native-compiler-rebuilt-2 \
  HIA_PRIMITIVES_DISJOINT_DIR=/absolute/tools/disjoint \
  LINUX_STRING_COPY_NATIVE_OUTPUT=/absolute/fresh/string-copy
make -f tools/linux_string_copy_v1.mk verify-linux-string-copy-v1-native \
  test-linux-string-copy-v1-replay \
  LINUX_STRING_COPY_NATIVE_OUTPUT=/absolute/fresh/string-copy
```

The dedicated GitHub workflow restores the qualified compiler pair, executes
this campaign, replays it and retains its evidence. The maintained author
checks the HIA source and ABI before execution.

Earlier temporary compilation probes and two campaigns were lost when the
execution service reset its `/tmp` filesystem during archiving. They are not
reconstructed or counted as retained evidence. The selected recovered
campaign was freshly compiled, executed and replayed after that reset.

This batch supplies four HIA components and runs no guest. Default-runtime
adoption remains separate; full Linux acceptance remains `HOLD`.
