# Original brk/mlock compiler output qualification

The frozen closed admission component and the composed VM component have one
successful local compile-only qualification. Each source was compiled twice by
its unchanged original released compiler. The two complete outputs for each
source were byte-identical. An independent reader then checked all saved inputs,
complete ELF files, ABI records, relocations and original command streams.

This qualification does not execute either component. It does not activate a
runtime route or establish current-task authority, MM lifetime, physical
publication behaviour, machine semantic equivalence, or a complete Linux brk
implementation.

## Exact source and object identities

| Item | Closed admission | Composed VM |
| --- | --- | --- |
| Source Git blob | 9d3349e18edee9ef43a46003c986a101791727c8 | 7d84d40df49ba7067f5f4db8f2bf6dc773c30376 |
| Source bytes | 44,526 | 312,118 |
| Original compiler SHA256 | 58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4 | e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b |
| Complete object bytes | 29,192 | 200,440 |
| Object Git blob | f26060c7d55175f8a62b058f0108c8ca0849ddf9 | 8266b3a44dd08f951439cd946f173add61cf01cd |
| Complete text bytes | 28,078 | 192,535 |
| Metadata bytes / records | 352 / 1 | 5,792 / 18 |
| Public exports / imports | 1 / 0 | 7 / 11 |
| External CALL relocations | 0 | 19 |

The closed export retains two readonly roots and one scalar: [6,6,1], five
machine words, a u32 result and effects mask 10. The new composed export retains
[6,7,1], five machine words, a u64 result and effects mask 30. The complete
composed object also retains every earlier export and all eleven imported
interfaces. Its original VM profile still admits only the existing privileged
publication and zeroing imports with their exact signatures.

The frozen source ABI and source-proof files retain their original author-stage
qualification fields. They were not rewritten after compilation. The new
execution and object evidence is recorded separately below.

## What actually ran

The unchanged observer e21488d7a35afc779e9650af2af10509049b03be made four original
compiler calls with empty PATH: two calls using the original 810,457-byte views
compiler and two using the original 885,855-byte VM compiler. All four recorded
exit codes were zero, all four stderr streams were empty, and each original
object equals both whole stdout streams for its source.

No linker, native prelink gate, source-model campaign, provider, component entry,
shared-library loader or guest ran in this qualification. The independent
reviewer ran only Python byte, AST, source-declaration and ELF/metadata readers.
It reused four unchanged pure reader definitions from
05374b0f2a2b72c5a9d01095cbf05cf3be831c2b; it did not import or execute the original
compiler observer or any HIA source.

The earlier dispatch observation 30a4ca0bb7af5abd8d08469657cf7b3f8e7323ba remains
unchanged. That attempt returned a transport error without a process result. It
provides no compiler exit status and receives no compiler PASS credit. The
successful local invocation is accounted separately.

## Complete evidence and independent checks

The original report is Git blob 484814fa858800e8ee7dd5393c52dfab418c4a69
(197,817 bytes). The independent review is Git blob
7820d650ba704212567c0955b68bfaaf5f9522bf (413,003 bytes).

The review re-read 43 frozen non-toolchain inputs, all 43 views toolchain files,
all 555 VM toolchain files, all 47 output artifacts plus the original report, and
its own fixed review evidence: 693 paths in total. Complete final readback
matched the original identities. It independently checked both complete
canonical ELF layouts, every metadata field, source export/import order,
parameter/result/effect encodings, all symbol entries and spans, and each
R_X86_64_PLT32 relocation with its original -4 addend and CALL bytes.

The complete saved inputs, original objects, duplicate compiler streams,
historical transport observation and review sources are preserved by the
unchanged bytes-only exporter. Raw JSON is retained verbatim; generated custody
metadata is additional evidence rather than a replacement for original files.

See [the original report](../validation/brk-mlock-original-compile-8180/original-report.json),
[the independent review](../validation/brk-mlock-original-compile-8180/independent-review.json),
[the archive manifest](../validation/brk-mlock-original-compile-8180/archive-manifest.json)
and [the delivery manifest](../validation/brk-mlock-original-compile-8180/delivery-manifest.json).
The archive includes the original 43/555 toolchain inventories, so later byte
readback need not rely on expiring Actions artifact retention.

## Remaining boundary

This result closes the original-compiler admission and complete-object binding
step for these two exact sources. It does not qualify the new composed memory
transaction, caller stack, boot integration, owner/snapshot producer, capability
authentication, or live MM consistency. The previous 2,474-case closed
source-model receipt is an unchanged historical input here; it was not rerun.
Broader runtime and Linux acceptance remain HOLD.
