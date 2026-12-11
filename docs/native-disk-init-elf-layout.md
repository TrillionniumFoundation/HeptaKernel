# Native disk-init ELF layout and stack request

The standalone disk-init runtime now calls `native_disk_init_elf_layout`
after its existing complete ELF metadata admission and before page planning.
This owner replaces the bootstrap's ELF header comparisons and initial-stack
request construction with compiled HIA. Initial CPU mode transitions,
page-table setup, physical page publication and pointer marshalling still
have assembly owners.

The source is `src/disk_init_elf_layout.hepta`; its complete public contract
and source identity are in
`compatibility/disk-init-elf-layout-abi.json`. It uses the unchanged pinned
`hepta.hia.program.link-views.v1` compiler profile.

## Admission and publication

The public function receives three borrowed views:

| View | Access | Required size |
| --- | --- | --- |
| Same immutable ELF file admitted by the metadata owner | Read-only | 176 through 65,536 bytes |
| Successful native metadata reply | Read-only | Exactly 32 bytes |
| Initial-stack request destination | Mutable | Exactly 40 bytes |

The destination must be valid and disjoint from both readable views for the
complete synchronous call. The existing borrowed-view profile requires the
caller to establish those external memory conditions; this owner does not
establish physical provenance or perform a general faultable user copy.

The function first checks all three lengths without reading their payloads.
It then decodes the ELF entry, program-header file offset, entry size and
entry count and compares each complete value with the supplied native
metadata. The fixed profile requires a header table at file offset 64,
56-byte program headers and exactly two entries.

Only after metadata binding does it admit the fixed mapping policy:

| Field | Required value |
| --- | --- |
| ELF kind | `ET_EXEC` |
| First program header | `PT_LOAD`, read/execute |
| First file offset | 0 |
| First virtual address | `0x40000000` |
| First memory extent | 4,096 bytes |
| First file-backed extent | At least 176 bytes, including both complete program headers |
| Second program header | `PT_LOAD`, read/write |
| Second file offset | 4,096 |
| Second virtual address | `0x40004000` |
| Second memory extent | 16,384 bytes |

The original complete metadata admission remains responsible for ELF magic,
machine, general file and memory bounds, alignment, segment overlap and the
entry's presence in file-backed executable bytes. This new owner is an
additional fixed-layout policy, not a replacement general ELF validator.
Both owners consume the same immutable file in the boot sequence.

After every check succeeds, HIA writes all five little-endian stack-request
words: stack base `0x40002000`, admitted entry, virtual `AT_PHDR`
`0x40000040`, program-header entry size 56, and entry count 2. The constant
virtual header address is justified by the admitted first segment's zero
file offset, fixed virtual base and complete file-backed header table.
The destination contains no preinitialized policy values from assembly.

The return statuses are 0 for publication, 1 for an invalid view size,
2 for inconsistent metadata or an unsupported header-table shape, and 8
for a fixed-layout refusal. Every refusal preserves the complete image,
metadata and destination. The bootstrap translates a nonzero layout result
to its existing `-ENOEXEC` stop. It never reaches page planning, page filling
or user entry after that refusal.

## Closed object graphs and loaded bytes

The previously qualified four-object Multiboot/E820/resource graph remains
unchanged and independently admitted. A second admission with the existing
capacity-24 native gate includes those same four objects plus this independent
ELF-layout object. Its contract is five objects, eight ABI records and three
external call relocations. There are no imports from the layout object into
the separate disk/VFS graph.

The disk/VFS graph retains its capacity-32 gate. Together with the five
separately bound privileged entry/device objects, the default runtime links
42 native objects. Thirteen assembly call sites resolve to declared HIA
exports, including the new layout entry. The build verifies all native text,
declared relocations, physical roots and ELF64/ELF32 loaded-byte agreement.
There is no new unified mixed-profile admission claim.

## Verification and limits

Run the host component suite against the actual selected runtime build:

```sh
python3 -B tests/test_disk_init_elf_layout.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-elf-layout-host
```

The independent 27-case matrix covers nine valid ELF variants, four metadata
mismatches, six root-size refusals and eight fixed-policy/header-coverage
refusals. It compares complete input, metadata, output and guard bytes.
The retained pre-integration native review produced source SHA-256
`8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6`
and object SHA-256
`029b291ed2df971abb56e1e045a98201b01c43902851008c21b29fccdfe843ee`.
Those identities do not qualify a later changed source or the complete boot.

The default runtime's separate PC/Q35 campaign remains the execution gate
for the integrated object graph. A build report still says `BUILT` with
`runtime_qualified: false`; only the corresponding guest campaign can
qualify its frozen image. Host component success does not claim CPL3
execution, arbitrary ELF layouts, dynamic linking, `execve`, scheduling,
general process ownership or full Linux compatibility. Whole-Linux
acceptance remains `HOLD`.
