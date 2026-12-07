# Native raw capture through real file exec and reexec

This evidence qualifies an independent fixture that combines the unchanged
native raw SYSCALL terminal, real native file publication, the published
F_SETFD/scalar and dup/close owners, and a new Core HIA selected-frame
constructor. The final main-Make execution passed the host campaign and all
28 PC/Q35 guests. The original raw-capture/file-exec refusal guard remains
unchanged and is separately exercised as a negative preprocessing check.
Full Linux acceptance remains **HOLD**.

The complete contract and reproduction command are in
[`docs/native-raw-file-exec.md`](../../docs/native-raw-file-exec.md).

## Final observed results

| Evidence | Result |
| --- | --- |
| New constructor native host calls | 616 |
| Correctly shaped calls also compared with the original native constructor | 601 |
| Exact page-boundary calls with read-only saved registers/request | 1232 |
| All-inaccessible malformed-view preflights | 3 |
| Independently compiled host semantic controls | 7 detected |
| Positive guests | 20: ten scenarios on PC and Q35 |
| Positive raw captures / selected returns / terminal exits | 1292 / 1272 / 20 |
| Positive real native file publications | 44 |
| Distinct actual CPL3 new-image entry snapshots | 44 |
| Subsequent reads of those entry snapshots | 694, including repeated reads |
| Positive native scalar / lifecycle calls | 456 / 148 |
| Precise hardware-fault control guests | 8: four compiled controls on PC and Q35 |
| Control raw captures / selected returns / publications | 332 / 332 / 14 |
| Control scalar / lifecycle calls | 104 / 48 |
| Distinct successful entries preceding the selected control faults | 6, read 84 times |
| Final runtime inputs reread | 10 host and 154 guest |
| Exact isolated fixture derivations | 6 |
| Source/object/ELF64/Multiboot readback | 14 linked builds, 42 native objects each |

Positive scenarios cover single file exec and alpha → beta → alpha, including
reuse of the first backing bank. Materialization, CAS and CLOEXEC-stage
refusals keep the old program running before a successful retry. Each
publication checks all 9024 canonical bytes, the native publisher receipt,
all 12288 materialized physical bytes and the actual mappings. Every original
160-byte raw capture remains byte-identical, including the terminal exit.
The new selected frame occupies a separately proved live BSS reservation.

The four controls independently compile a constructor that changes one frame
word at the first, second or third actual successful publication. They require
the exact CPL3 read or instruction-fetch page fault, with matching error,
RIP/RSP/CR2, all fifteen GPRs, flags and GS. A timeout, generic failure marker
or early failure cannot pass. Their preceding normal calls and complete real
publications must still match the positive contract.

The user-written entry snapshot records the GS selector. Hidden base evidence
is separate: actual setup/callback RDMSR records, the descriptor address and
kernel stack top at later genuine SYSCALL entries, and independent control
fault traces. This fixed profile has user GS base zero. These observations do
not establish arbitrary TLS context switching.

The normal single-exec and alpha/beta/alpha programs also execute as identical
ELF bytes under Linux, with their independent descriptor, cursor, CLOEXEC,
executable-write-exclusion and final-file checks. Synthetic publication
refusals are device controls. The separate canonical F_DUPFD campaign is not
claimed as part of this raw-capture composition.

## Exact retained artifacts

`originals.tar.xz` is **832620 bytes** and contains **1209 entries**: 1208
hash-listed payload files plus `artifact-manifest.json`. Every entry was
decompressed and read back byte for byte after packaging.

```text
archive SHA-256
aad2506ba7b9d6624af17af498b49943ac76ba920d115ad1e67ddb80117e4446

uncompressed manifest SHA-256
786a8fa2071ca110fb803cfeac1f40db914e3b648c0ebcb79827d55991decd88

uncompressed host report SHA-256
77f2bad0107ccf0d53bba3f608aecc2c04e6cf1d84de38ee70f2f0636c63f3bc

uncompressed guest report SHA-256
6787ce6d04f3bbe3f0239fa91ebce783e438f08c912f16062fb29f357ae8a6db

new constructor source SHA-256
e9cdcba993343a877f9426038f9ae161d1a6439e9b398c329512a6a72df25452

new constructor native text SHA-256 (7924 bytes)
b34b2b58c6df869d7cfcbbd16776a089a6088e343f6e9da4eaa85f9ff0c91983
```

The archive contains the executing native objects and shared libraries,
compiled mutations, complete guest images, raw frame streams, debug/exception
traces, process receipts, Linux observations, qualification reports and all
seven artifacts for each privileged compiler. It retains both original and
derived runtime input bytes, the exact replacement records, actual generated
payloads, the unchanged original guard's failure output, and a literal diff
between the original callback and the separately authored fixture.

`readback/source-object-elf-multiboot.json` records an independent post-run
ELF parser's exact native-text comparisons. `make/` retains the actual final
Make command and output. `integration-after-execution/` records Make, CI,
documentation and the independent Make include; the final Make receipt also
checks its frozen Make and CI identities before and after execution.

The compressed reports and manifest beside the archive are exact copies of
their uncompressed originals. `summary.json` records source hashes, tool
identities, counts, scope and limits. Absolute paths in original reports
identify the session locations; their corresponding archived bytes remain
available through the manifest after transient workspaces are removed.

## Retained development failure

`development/parent-elf-capacity/` retains the first failed reexec composition
with its 152 original inputs, exact derived files, native objects and linked
programs. Adding the full entry witness made the parent `.text` 3824 bytes;
the existing 176-byte compact ELF header would make a 4000-byte payload. The
original 3840-byte admission rejected it before that packed ELF was written
and before any VM ran. The retained linked parent ELF is 5912 bytes, including
its linker metadata; it is not mislabeled as the rejected compact payload.

The final fixture keeps the same bound and complete register checks. It uses
shorter equal-value argument instructions for the bounded reexec stimulus,
asserts their arguments fit the unchanged values, and leaves the existing
flag-establishment sequence intact. The final ordinary and refusal parent
payloads are 3658 and 3790 bytes respectively. The production HIA constructor
did not change. This development failure receives no qualification credit.

Existing assembly loader coordination, ABI transport and independent
observations remain explicit. This is a bounded single-BSP, exclusive-owner
profile, without general scheduling, arbitrary TLS, faultable user pointers,
signals, SMP or a complete Linux process implementation.
