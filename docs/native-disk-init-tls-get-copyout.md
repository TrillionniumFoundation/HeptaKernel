# Native TLS GET copyout component

This component handles Linux x86-64 `ARCH_GET_FS` and `ARCH_GET_GS` after the
existing TLS frame owner has authenticated the current callback and prepared
its request, snapshot, and complete architecture plan. It adds one HIA
User-view caller. The complete native component links that caller with the
original architecture planner, usercopy planner, anonymous-page ownership
provider, and privileged usercopy transfer provider. All four providers retain
their complete original object bytes. The caller has three direct import
sites; the usercopy planner has the fourth transitive external call.

## Entry and authority

`native_disk_init_tls_get_copyout(raw: mutbuf, tls: mutbuf, work: mutbuf) -> u64`
uses the released User-view profile and six integer machine words. The roots
must be disjoint and exclusively owned. Their exact lengths are 160, 1024,
and either 122880 or 8192 bytes. The larger work root requires callback token
2; the smaller legacy root requires token 3. Full-width root lengths, token,
task identity, generation, healthy phase, current snapshot, raw option and
destination, and the original full architecture plan are checked before any
publication. The Linux syscall number and option use their specified low
32-bit values; the destination retains all 64 bits.

The frame supplies one current-callback token only after fresh snapshot
acceptance. The copyout consumes it exactly once. IDLE requires generation
zero; COMPLETE requires a nonzero generation. FAILED and PENDING remain
fail-stop states. The owner identity, generation, all 320 owner bytes, and
the previous SET evidence at TLS offsets 592 through 927 remain unchanged.
The only TLS write is clearing bytes 928 through 935. Raw-frame bytes 112
through 119 receive the Linux result. All other raw bytes are preserved.

## Complete eight-byte admission

For an owned initial-user or anonymous mapping, the component writes the
existing usercopy request at work[79448:79512] and calls the original planner
with the existing 65600-byte owner root. A successful plan must authorize
exactly eight bytes. A seven-byte prefix, an invalid second page, overflow,
an unmapped address, or a read-only page is an EFAULT before any stage or
user-memory write. Only then is work[66016:66024] overwritten with this
callback's full snapshot value. The remaining 4088 staging bytes are
preserved. The real terminal rechecks both segments, page-table identity,
and permissions before copying; it must return exactly eight. A short or
otherwise unexpected terminal result is an internal failure, never Linux
success.

The planner may write work[79512:79704] after a valid request. Thus a bad user
destination can consume the token and change this existing private request
and plan workspace while leaving every user byte, all 320 owner bytes, and
the previous SET evidence unchanged. A failed shape, identity, token,
snapshot, or architecture-plan check changes none of the three supplied
roots. No new resident scratch root is introduced.

For the original legacy user window, work is the complete 8192-byte backing
of [0x600000, 0x602000). The full destination range must fit before any byte
is written. The last eight bytes succeed; the last seven bytes fail without
writing. This mode writes no system-context request, plan, or stage bytes.

## Legacy page-table custody

The legacy mode is valid only in the bound default runtime, with its existing
page-table writer closure. `disk_init_user_paging.hepta` creates the two
copy-page PTEs for the page-aligned `user_first` and `user_second` backings
with user, writable, present and NX bits. The low PML4, PDPT and copy-PD path
also grants user access. The following 0x602000 page is absent.

`disk_init_loader_alias_retire.hepta` removes the separate five supervisor
loader aliases at 0x610000 through 0x614000. Its complete retirement checks
preserve copy-PTE entries zero and one. The actual arena anonymous publisher
changes the distinct user-PD entry for [0x40200000, 0x40240000); it does not
write either legacy PTE or that window's parent path. The existing usercopy
terminal writes admitted user backing, not page tables. Runtime binding must
preserve these exact original providers, page-table identities and user
permission observations. A fixed virtual-address comparison alone is not
permission evidence.

This contract assumes the existing single-BSP, interrupts-disabled callback,
no concurrent user or page-table writer, and no NMI user-memory actor.
It makes no SMP atomic-visibility or arbitrary asynchronous-fault claim.

## Linux reference and evidence boundaries

The pinned reference is Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Its
[architecture implementation](https://github.com/torvalds/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/kernel/process_64.c)
uses `put_user` for GET. The exact retained
`tests/linux_reference/arch_prctl_get_copyout_putuser.S` is upstream
`arch/x86/lib/putuser.S`, Git blob
`46d9e9b98a618fa684a2d8eb2c12e144e6ecc717`. Its x86-64 eight-byte path
uses one 64-bit store and an EFAULT fixup; the two-store path is conditional
on x86-32. This source observation is supplemented by the independent
94-case reference program and complete backing-memory oracle in
`tests/linux_arch_prctl_get_copyout_reference.py`. The program covers FS
and GS, every page-straddling offset, first- and second-page read-only cases,
a protected or unmapped second page, and full-width invalid addresses.

The component report records actual double native compilation, original
provider qualification, complete native text and metadata binding, sealed
link inputs, and the measured complete call graph. It never executes the
privileged terminal on the host. Host behavioral tests use an explicitly
identified copy-terminal double while executing the real new HIA caller and
all three ordinary providers. Their results and mutation rejections are
separate from production runtime and guest evidence.

An embedded runtime must provide its own exact object inventory, two
independent User-view metadata headers, borrowed-root and terminal binding,
full syscall stack proof, and real guest campaign. The original User-view
whole-section observer remains strict; this component does not masquerade
the scalar kernel terminal as a Kernel-buffer contract. Existing TLS mixed
metadata stays at 22 records, and this caller contributes a separate four
record User-view header. All full Linux acceptance and rewrite-completion
claims remain HOLD.
