# Owned-page pathname metadata output

The composed HIA frame now routes bounded `stat`, `lstat` and `newfstatat`
output to initial process pages and the existing anonymous window. It reuses
the fixed-size 144-byte output planner and physical terminal already used by
`fstat`. Pathname input remains in the original resident user window. Full
Linux acceptance remains HOLD.

## Request and metadata ownership

Selection uses syscall numbers 4, 6 and 262 after the existing low-32-bit
normalization. For `stat` and `lstat`, the original output is RSI; for
`newfstatat`, it is RDX. An output starting in `[0x600000,0x601000)` retains the
original VM/frame route. The original complete raw and saved register frames
are preserved, including the ignored full-width argument words.

The unchanged `native_vfs_open_packet` owner creates a 224-byte request from
the saved 128-byte register frame and the existing 96-byte namespace. The
caller copies the complete 4096-byte legacy user page into its existing
staging page before requesting metadata. This snapshot preserves pathname
contents and the unchanged owner's pointer-validation and error-order rules.
No extra physical allocation or new assembly policy is introduced.

The unchanged `native_vfs_newfstatat` provider then creates metadata in that
staging page. For `stat` and `lstat`, five private packet words are temporarily
normalized: number 262, full-width `AT_FDCWD`, the original RDI pathname,
the staging output address, and flags zero or `AT_SYMLINK_NOFOLLOW`. For
`newfstatat`, only its private output address changes. Every temporarily
changed full 64-bit word is restored before either error publication or
output planning. The original packet and namespace remain available for
independent comparison.

Metadata errors skip owned output planning and copying. Success uses the
original output address and a fixed count of 144 bytes. An exact complete
copy returns zero; an admitted partial or zero prefix returns `-EFAULT`.
An inconsistent terminal result returns `-EIO`. The shared planner and raw
physical terminal retain their existing ownership, CR3, PTE, generation,
alignment and mapping checks. No VFS commit executes, and descriptor/OFD
cursors and canonical VFS state remain unchanged.

The staging tail equals the complete legacy-page snapshot for these pathname
queries. This differs from `fstat`, which preserves its preceding staging
tail. Each independent oracle checks the appropriate complete root rather
than comparing only the returned record.

## Native composition and layout

The ordinary closure has 15 objects, 24 ABI records and nine relocations; it
passes the unchanged gate24. The packet builder, sequential and positional
VFS owners, and anonymous ownership provider are shared with the retained
64-object base only after complete object-byte equality. There are eleven
unique ordinary providers, one composed caller and one privileged terminal:
77 objects in the final image. The original pathname-stat owner is rebuilt
for the host differential campaign; it is not added to this image.

The caller has thirteen imports and fifteen external call sites. The final
verifier binds all thirteen added native texts and twenty-four added external
relocations, reruns the original 64-object verifier, seals every input and
checks both executable encodings. The first measured image ends at
`0x3fa000`, leaving 20,480 bytes before the unchanged DMA reservation at
`0x3ff000`. The original linker assertions remain enforced.

## Observed verification

The source-bound 77-object image was built and independently verified. Its
ELF32 SHA-256 is
`0ea0e18e3b963e1cfb1b06210197686560097331dbe3eb9e0f089fccc95de298`.
The build result remains `BUILT` with `runtime_qualified: false`.

The actual compiled caller passes 582 invocations and 1,227 instrumented
imports, checking 50,154,432 complete-root bytes and 223,488 guard bytes.
Those tests check exact argument order, normalization/restoration, metadata
errors before output planning, retained positional I/O, and original frames.
All imports in this caller campaign are nonprivileged doubles.

The separate ordinary-provider campaign executes 77,171 actual HIA native
calls: 29,260 packet calls, 29,260 normalized metadata calls, 18,645 direct
comparisons with the separately compiled original pathname-stat owner, and
six incorrect-normalization controls. It compares 652,432,864 complete-root
bytes and 29,633,664 guard bytes. It verifies complete requests, staging and
canonical state, including high register words, flag validation, empty/NULL
path queries, descriptor precedence and original path-owner equivalence.
The normalization in this particular campaign is authored by the host; it
does not establish execution of the composed caller or privileged terminal.

The separate guest campaign now passes in
[remote CI run 49044008046](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49044008046)
at `d6badbd4`: four actual guest boots execute 146 syscalls, including 90
metadata calls, and copy 3,900 bytes. The same job passes retained owned
read/write, fstat, positional-I/O, process and permission-enforcement campaigns.
The [CI receipt](../validation/owned-memory-ci-d6badbd4/README.md) retains the
complete job log, exact workflow, source-bound test inputs and API run/job/
artifact identities. It records observed log summaries separately from the
earlier prepared counts. The artifact payloads have not been downloaded or
independently rehashed for this receipt.

This qualification belongs only to the exact 77-object image above, including
its original 256 KiB boot stack. It supplies separate runtime evidence without
rewriting the immutable build result and does not establish qualification of
a later source or layout change. The enforced user faults retain their
fail-stop contract; fault recovery remains unqualified.

## Reproduction

The usual runtime target builds the ten locked compiler profiles and retains
their qualification receipts. The new campaigns are:

```sh
make test-disk-init-owned-stat-metadata
make test-disk-init-owned-stat-runtime
```

The metadata target separately builds the unchanged original pathname-stat
owner and compares it with the runtime's admitted provider closure. The
guest target requires the qualified QEMU executable and its exact binary
identity, and verifies the source-bound runtime before starting a guest.
The ext2 runtime workflow runs these beside retained owned read/write,
`fstat`, positional I/O, process, memory and permission-fault campaigns.

Owned pathname input, arbitrary fault recovery, general Linux usercopy,
process creation, scheduling, SMP and every whole-Linux gate remain open.
