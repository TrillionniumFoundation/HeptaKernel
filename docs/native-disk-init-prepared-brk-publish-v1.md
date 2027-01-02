# Prepared heap publisher and the production copy window

The prepared `brk` path reached its real publisher in a 120-object QEMU
runtime, but the original heap guard rejected every growth transaction.
Its `bp_identity` required all 512 entries in the kernel page directory to
be identity-mapped 2 MiB leaves. Production startup deliberately replaces
entry 3 with the ordinary page table for the copy window. The publisher
returned status 9 and the coordinator correctly returned the old break.

`disk_init_prepared_brk_publish_v1.hepta` is a separately compiled derivative
for that production layout. It keeps the public
`native_disk_init_anon_publish` ABI. The author tool binds the exact original
publisher and ABI, replaces only `bp_identity`, adds `bp_copy_window`, and
checks a complete inverse back to the predecessor. All other original
function bodies are unchanged. The original publisher and earlier component
receipts remain available under their original identities.

## Paging state required before publication

| Region | Required state | Hardware bits permitted |
| --- | --- | --- |
| Kernel PD entry 3 | `(root + 12288) | 7`, pointing to the copy page table | Accessed only |
| Other 511 kernel PD entries | Original identity-mapped 2 MiB leaves | Accessed and Dirty |
| Copy PT entries 0 and 1 | Protected header's two staging frames, present/user/writable/NX | Accessed and Dirty |
| Copy PT entry 511 | `0x7ff000 | NX | 3`, supervisor-only guard mapping | Accessed and Dirty |
| All other 509 copy PT entries | Exactly zero, including retired loader slots 16–20 | None |

The staging pair is page aligned, lies within the already bound kernel
extent, and is disjoint from the six paging structures and the 65,600-byte
system context. The protected header at context offset 53,248 must contain
the retired phase, exact kernel extent and root, zero reserved words, and
the staging pair address. The new guard performs a complete copy-page-table
comparison before the unchanged publication loop can write its first PTE.

This preserves strict nonleaf permissions and rejects residue in absent
entries. Allowing Accessed or Dirty on present leaves does not permit those
bits in an entry that should have been cleared during loader retirement.

## Separate verification records

The source evaluator directly interprets the new guard with supplied value
maps. It covers the real split layout, header binding, copy-pair geometry,
permissions, retired slots and hardware-bit handling. An independent
byte-snapshot model derives its geometry from the pinned loader-retirement
source. Neither obtains its expected answer by calling a native publisher.

The native build uses the existing pinned kernel compiler. It retains the
exact object, metadata and linked text, and applies the existing stack
policy of three times the measured call depth plus 4,096 bytes. The
standalone publisher requires **42,016 of 65,536 bytes**, with 40 reachable
functions and 10,874 reachable instructions. This build stage executes no
publisher entry. Full runtime composition and boot/fault/syscall/callback
stack checks have separate reports.

The fixed 120-object image subsequently returned the expected public
values on both PC and Q35 diagnostic boots, including heap growth,
shrinking, release, query and policy refusal. These diagnostic observations
are retained separately from complete-state guest qualification. The
default runtime remains unchanged until its complete adoption gates pass.

## Commands

```sh
make test-prepared-brk-publish-source
make build-prepared-brk-publish \
  HEPTA_KERNEL_COMPILER_DIR=build/kernel-compiler
make verify-prepared-brk-publish
```

The source and native-build checks also run in
`native-hia-brk-publish-build.yml`. Its artifact includes the new derivative
and independent geometry record alongside the predecessor's evidence.
Full Linux acceptance remains **HOLD**.
