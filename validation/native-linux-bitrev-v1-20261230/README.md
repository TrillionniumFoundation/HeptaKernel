# Native generic bit reversal: retained execution

The four new HIA exports completed a native x86-64 campaign and an independent
saved replay on 2026-12-30. The exact source and ABI are included in the complete
campaign archive; its source SHA-256 is
`1a57632f6d0e007410e260bd4a4c85c79eb523136b57be637c22a8d5c9298a02`.

| Export | Actual HIA calls | Original-C calls |
| --- | ---: | ---: |
| `native_linux_bitrev8_v1` | 2,482 | 4,964 |
| `native_linux_bitrev16_v1` | 67,762 | 135,524 |
| `native_linux_bitrev32_v1` | 2,226 | 4,452 |
| `native_linux_bitrev8x4_v1` | 3,250 | 6,500 |
| Total | 75,720 | 151,440 |

The original-C calls exercise both the generic table and the constant-macro
implementations for every input. Independent expected values are computed by
moving individual bit positions. The campaign includes all 256 byte inputs,
all 65,536 halfword inputs, all byte values in four independent byte lanes,
512 basis/complement cases, 200 narrowing cases and 8,192 fixed full-u64 samples.

Four additional native calls execute four separately compiled incorrect HIA
modules. All four are rejected by their value comparison: omitted pair exchange
returns 64 instead of 128; high-return contamination returns 2^40 instead of 0;
omitted halfword exchange returns 32,768 instead of 2^31; incorrect lane order
returns 2^31 instead of 128. Their complete sources, objects and admission
reports are retained.

Every correct export passes the existing stack policy. The maximum required
stack is 8,272 bytes out of 65,536; the bound is reconstructed from the actual
linked instructions. No object import or relocation is present.

`report.json` is the original unmodified campaign report. `summary.json`
contains the totals and archive identity. `archive-members.json` records the
size, SHA-256 and mode of every retained regular file. The complete archive was
read back member by member, including all observation rows, five native builds,
unchanged Linux inputs, host shims and the source dependency snapshot.

The retained report preserves the actual local paths from the execution.
Saved replay uses those paths and the same pinned compiler profiles; a fresh
checkout can run a new campaign using the commands in
[the component contract](../../docs/native-linux-bitrev-v1.md).

This is a component qualification. Default runtime adoption and guest caller
integration remain separate; whole-Linux acceptance is `HOLD`.
