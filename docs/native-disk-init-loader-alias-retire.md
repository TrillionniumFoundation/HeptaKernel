# Native disk-init loader-alias retirement

The default runtime now ends the lifetime of five temporary ELF loader aliases
after the native ELF page owner completes every fill. A separate native HIA
owner validates the original request and complete active table slab, clears
five leaves, reloads the same CR3 and publishes a retirement receipt. Stack
initialization and first user entry follow its success guard.

This retires `0x610000..0x615000` and the corresponding shared high-half aliases
at `0xffff800000610000..0xffff800000615000`. All six PMM allocations and every
initial user mapping remain. The frames' supervisor identity mappings and
their high-half mirrors remain writable. This is not a global W^X result or
removal of every writable kernel alias to user code. Physical reclamation,
dynamic VM syscalls, concurrent publication, scheduling, SMP and whole-Linux
acceptance remain **HOLD**.

## Native boundary and caller ownership

`src/disk_init_loader_alias_retire.hepta` uses the existing
`hepta.hia.program.kernel-tlb.v1` profile and exports the scalar entry
`f0(request:u64,tables:u64,receipt:u64) -> u64`. The linker changes only its
public ELF symbol to `native_disk_init_loader_alias_retire`. The
[source-bound ABI](../compatibility/disk-init-loader-alias-retire-abi.json)
records the exact contract.

| Argument | Pointed storage | Alignment | Meaning |
| --- | ---: | ---: | --- |
| `request` | 320 bytes | 8 | Original paging-v3 header and genuine adjacent 256-byte `HKUSR001` claim |
| `tables` | 24,576 bytes | 4,096 | Active PML4, PDPT, kernel-PD, copy-PT, user-PD and user-PT pages |
| `receipt` | 64 bytes | 8 | Initially zero retirement publication |

These are addresses, without native buffer lengths. The caller must own and
map the complete resident extents. Numeric admission cannot establish storage
provenance or detect a short external buffer. Final image binding establishes
the actual root storage and argument addresses. Python reference shape errors
are harness errors, not native status-6 coverage.

One exclusive BSP must exclude every low/high loader-alias user and PTE writer
until retirement and reload return. IF is clear, but that alone does not
exclude NMI, reentrant handlers or concurrent agents. Those uses remain outside
the contract. Current code, stacks, tables, request and receipt use unaffected
resident kernel mappings. All five ELF fills must already have succeeded;
the owner relies on bound caller order rather than an extra ELF receipt root.

## Admission and publication order

The owner checks IF first, then paging mode: CR0 requires PE, WP and PG; CR4
requires PAE and excludes LA57 and PCIDE; EFER requires LME, LMA and NXE.
Root alignment, bounded arithmetic and pairwise disjointness are checked before
the first pointed-memory load. Every root must fit inside
`[0x100000,0x5df000)` and the request's aligned declared kernel extent. The
existing 8 KiB user-copy backing must also fit and remain disjoint.

The immutable request must have version 3, three zero former static backing
slots, the actual table address and a complete valid six-page claim. Claim
admission covers all fixed fields, metadata/arena bounds, six distinct aligned
physical pages, their arena indices and the free-count transition. Physical
ownership is separately established by the [native claim owner](native-disk-init-user-memory-claim.md);
retirement does not query or rewrite allocator metadata.

The receipt must be entirely zero. Actual CR3 must equal the table base.
Required parents at flattened indices `0,256,512,513,1027,2048` are checked
before the complete 3,072-entry scan. Only accessed bit `0x20` is ignored in
present parents; present huge/PTE leaves admit accessed/dirty bits `0x60`.
Every absent entry is compared to exact zero. Parent dirty bits and A/D bits
in absent entries are refused.

All ordinary refusals precede the first explicit memory store. Success clears
copy-PT indices 16 through 20, flattened indices 1552 through 1556, at byte
offsets `12416,12424,12432,12440,12448`. No other table entry changes. Both
virtual alias ranges share those leaves. A same-root CR3 write follows the
clears; CR3 is read again before receipt fields and the final magic publication.
There is no ordinary refusal branch after the first clear.

Admission uses two 32-bit MMIO reads per word, with no compare-and-exchange
read that could write table memory. Each output word uses two 32-bit MMIO
stores, low half then high half. Neither individual 64-bit stores nor the
complete operation are claimed atomic. Exclusion covers the whole sequence
and local reload. Existing leaves are not global; SMP shootdown is not supplied.

| Status | Condition and precedence |
| ---: | --- |
| 16 | IF set; checked first |
| 6 | Unsupported mode, numeric geometry, request, claim or image bounds |
| 17 | Nonempty receipt, before CR3/table inspection |
| 9 | Wrong active CR3 or required parent mismatch |
| 10 | Any other unexpected complete table content |
| 0 | Five leaves cleared, local reload completed and receipt published |

Repeating the ordinary call with the published receipt returns 17 while
preserving that receipt and the retired table. Clearing a receipt alone would
not reconstruct the expected pre-retirement table; the pure model covers
that condition separately. The documented repeat test needs no guest memory
or CPU-control manipulation.

## Retirement record and executable binding

The receipt has eight little-endian words:

| Offset | Value |
| ---: | --- |
| 0 | `HKLDR001`, published last |
| 8 | Version 1 |
| 16 | Active table base |
| 24 | Loader alias `0x610000` |
| 32 | Five retired pages |
| 40 | CR3 read before table validation |
| 48 | CR3 read after the same-root write |
| 56 | Reserved zero |

A separate 16-byte state records calls and full-width status. Architecture
passes the original request, actual table slab and dedicated receipt. Final
image checks bind argument instructions, counter, direct native call and
status guard in both ELF encodings. The first counter instruction is exactly
at the successful ELF-fill guard return. Retirement's guard is followed by
phase 9 and native stack setup.

The added privileged owner brings the default composition to **58 objects and
24 external native call sites**. Ordinary, boot and PMM graphs remain 32,
eight and four objects under existing admissions. Fourteen privileged objects
use existing profiles; there are still eight compiler selections and no new
mixed-profile gate.

The helper checks seven retained HIA helper bodies under explicit renames or
scalar-read adaptations, the complete source hash, pinned kernel compiler,
two identical compilations and whole-object sealed readback. Final linking
binds all 58 native objects and both images. The prior 57 objects are unchanged.
Compilation and binding do not execute the privileged function on the host.

## Independent checks and reproduction

Use the eight qualified compiler roots in the
[build guide](build.md#build-the-standalone-disk-init-runtime), then fresh
output directories:

```sh
make disk-init-runtime
make test-disk-init-loader-alias-retire-reference \
  DISK_INIT_LOADER_ALIAS_RETIRE_REFERENCE_OUTPUT=build/loader-retire-reference
make test-disk-init-loader-alias-retire-refusal \
  QEMU=/path/to/qualified/qemu-launcher \
  QEMU_BINARY=/path/to/qualified/qemu-system-x86_64 \
  DISK_INIT_LOADER_ALIAS_RETIRE_REFUSAL_OUTPUT=build/loader-retire-api
```

The reference also runs without a compiler or guest:

```sh
python3 -B tests/test_disk_init_loader_alias_retire_reference.py \
  --output build/loader-retire-reference-direct
python3 -B tests/test_disk_init_loader_alias_retire_refusal.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu /path/to/qualified/qemu-launcher \
  --qemu-binary /path/to/qualified/qemu-system-x86_64 \
  --output build/loader-retire-api-direct
```

The reference imports no production source, builder or guest observer. Its
command-line runner checks the public ABI range against independently fixed
model limits; the ABI never supplies expected results. The current model covers
roots entirely above the former `0x3ff000` limit, each root and the copy window
ending exactly at `0x5df000`, the next aligned crossing, and a declared image
that is too short or too large. These model calls add no native execution credit.
It authors the topology and selected hardware A/D bits, compares every other
word after retirement, and independently walks both loader mirrors, all user
pages and retained supervisor identity mappings. CPU input is the call-time
state, not a later CPL3 snapshot's IF bit.

Guest observers receive the expected lifecycle stage externally. They compare
the full receipt/state, original request/claim, every table entry, six
independently predicted physical owners, PMM roots and initialized frames.
They do not reconstruct pre-retirement A/D bits from the poststate. Final CR3
and receipt witnesses do not directly measure the write instruction or cached
TLB state; exact native text and call binding provide separate evidence for
the reload sequence.

## Executed evidence

The [2026-12-12 retirement receipt](../validation/native-disk-init-loader-alias-retire-20261212.json)
identifies the 1,558,768-byte ELF32 image with SHA-256
`75c36e640d818b3e6bba69722a62fc794dd783e22cbc4c885de09dcc4fb5155d`.
Its linked kernel extent ends at `0x358000`; 183 runtime inputs are bound.
These are local qualification results, not a completed remote CI run.

The archived pure-reference campaign passed nine tests with 3,273 modeled calls: eight successes
and 3,265 refusals, plus six separate harness shape errors. Coverage includes
all 3,072 table slots, all 40 header/claim words, all fifteen duplicate-page
pairs, every receipt byte, geometry/mode bounds and refusal precedence. Native
call and guest execution counts are both zero. The expanded-range reference
requires a fresh report; it does not change that archived campaign's counts.
Repeating the Make model gate
does not add distinct coverage or native executions.

| Actual guest campaign | Boots | Result |
| --- | ---: | --- |
| PMM and user-memory matrix | 10 | Eight six-page claims, 48 allocations, two early memory refusals, 616 syscall/return pairs, 2,949 CPL3 IRQs, including 74 resumed idle IRQs |
| Ordinary runtime | 12 | Four successful programs, 308 syscall/return pairs and two native layout refusals |
| Process termination | 6 | 150 syscalls and 144 returns; 54 `fstat` requests and 4,320 stat bytes compared |
| Stop paths | 4 | Four delivered exceptions/native reports and 264 exact diagnostic bytes |
| Early CR3 caller fixtures | 4 | Refusal before device/ELF/retirement; all 58 native objects retained |
| Retirement API caller fixtures | 4 | Six retirement calls: two successes, two unaligned-request status-6 refusals and two repeated-call status-17 refusals |

Together these contain **40 boots, 1,074 syscalls and 1,068 completed returns**.
Thirty-six boots claim six pages each: 216 allocations and zero frees. There
are 28 actual retirement calls, 24 successes and four refusals; fourteen boots
stop before a retirement call. Twenty-two boots initialize all six frames;
four API boots initialize only code/data. First-snapshot initialized frame
comparisons cover 622,592 bytes. The four API fixtures account for 81,920 of
those bytes and keep four pre-stack-init pages opaque. Their documented
argument/replay variations retain all 58 native object bytes unchanged.
Only statuses 0, 6 and 17 are exercised by this guest retirement campaign;
the broader refusal cases remain pure-model and source-review evidence.
The PMM campaign rejects 428 altered saved-observation controls without
writing live guest memory or changing live CPU state.

The Make/cache upgrade preserves 2,059 prior-revision files, binds all 183
sources and produces both ELF encodings byte-identical to the direct build.
A repeat selects the same revision with no new build or QEMU boot. The
earlier [six-page receipt](../validation/native-disk-init-user-memory-20261212.json)
retains its separate 57-object image, host calls and guest totals. Those
totals are not added to this checkpoint. This result closes only the bounded
temporary-alias lifetime; general memory management and Linux completion
remain **HOLD**.
