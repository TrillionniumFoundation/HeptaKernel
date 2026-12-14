# Isolated typed kernel-TLS source draft

This is an **unexecuted source checkpoint**. It adds a new compiler-author
overlay, a separate metadata observer and a separate stack observer. It
does not replace the qualified kernel-buffer compiler, either existing
stack checker, any lock, the default runtime or an ordinary prelink gate.

The concrete new capability is clearing the selected visible TLS selector
to the constant zero before a real base write. The base-only terminal
remains unchanged. Its earlier qualification cannot qualify these new
operations, the new producer or the new SET source.

## New header and two operations

The header is **hepta.hia.program.kernel-tls.v1**. The old Core,
kernel-seg and kernel-buf headers retain their old mode and output paths.

| Operation | Parameters and result | Required effects | Normal emitted operation |
| --- | --- | --- | --- |
| x86.fs.selector.clear_zero | No parameters, void | privilege, trap: 24 | Clear EAX; load constant zero into FS |
| x86.gs.inactive.clear_zero | No parameters, void | privilege, atomic, trap: 56 | Clear EAX; SWAPGS; load zero into GS; MFENCE; SWAPGS |

Neither operation accepts a selector, an address or instruction bytes
from the subject. The FS operation leaves the resulting base unspecified
until the caller performs the following explicit FS_BASE write. The GS
operation likewise leaves the inactive user's base unspecified until
the following explicit KERNEL_GS_BASE write.

For GS, the pair matters. A direct MOV to GS while trusted kernel GS is
active can change the active base. The normal Linux helper instead swaps
to the user's GS domain, loads the selector, fences on affected machines,
and swaps back. The fixed primary source is
[Linux entry_64.S](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/entry_64.S),
blob 253f0a585927fe8b18519dd560eb4e702f8c893d, function
asm_load_gs_index. This new constant-zero lowering takes the normal
domain-preserving sequence and emits MFENCE unconditionally. It does
not adopt Linux's exception fallback or claim its asynchronous-entry
protocol.

The two SWAPGS instructions and the intervening MOV/MFENCE are one
compiler lowering. It emits no call, branch, spill, memory reference or
stack change inside that interval. MFENCE is reflected in the declared
atomic effect; that effect does **not** mean the whole sequence is
architecturally atomic against NMI, debug or other asynchronous entry.

CPL0, kernel-GS-active meaning, valid long mode, a stable CPU/current task,
and an entry protocol that excludes or correctly preserves the transient
GS domain remain caller obligations. IF=0 cannot establish those
conditions by itself.

## Separate ABI and unchanged predecessor paths

The new export metadata is **.hia.ktls**, magic **HIAKTL01**, contract 8.
Its header is 32 bytes and every record is the predecessor's exact
320-byte typed export layout. The source permits the same public
scalar/buffer types, at most six SysV machine words and at most one
scalar or void result. A borrowed buffer consumes consecutive pointer
and byte-length registers. Its exact extent remains a source guard.

There are no imports or external relocations. The observer retains the
strict single-object rule: one complete .hia.ktls section and the
whole original object text must survive linking. It is not .hia.abi,
not the ordinary gate with capacity 24, and not qualification to merge
multiple metadata documents.

The new mode occupies workspace bytes [216,224), immediately before the
existing relocation-count word at 224. The fixed upstream generator,
its seven kernel extensions, and the two existing local overlays have
no pre-existing direct state use of 216. The existing per-pass clear of
[0,256) already covers it; the new header also explicitly resets it.
The new operations require all of modes 200, 208 and 216 to be 1. Old headers
cannot use the new operations, even if they declare the corresponding
effects.

Old kernel-buf objects retain .hia.kbuf, HIAKBF01, contract 7. Old
kernel-seg and Core objects retain their original formats. New tokens
are appended after all old tokens; no old identifier is renumbered.
All predecessor lowering bodies and typed wrappers remain in use.
Full old-object equality is a required future observation, not a
result established by this static review.

The source author pins the unchanged local buffer overlay and the
fixed upstream generator/qualifier/seven kernel extension blobs.
Its document hook runs after the complete predecessor author has
installed the kernel, selector-read and typed-buffer extensions.
No released module is replaced in the repository.

## Capacity and stack boundaries

The original limits remain 192 functions, 2048 blocks and 11000 instructions,
16000 relocation records, 128 exports, 2 MiB workspace, and independent
1 MiB source/output bounds. This checkpoint does not execute the author;
there is no measured new shape and no exemption if a bound is exceeded.

tools/check_hia_kernel_tls_stack.py is a separate copy of the qualified
typed observer. Its only instruction-admission addition is operand-free
SWAPGS with exact bytes 0f01f8, accounted as zero synchronous stack debt.
All original SP/BP/R12 restrictions, frame access checks, direct-call
analysis, recursion refusal and policy remain. The existing canonical
and kernel-buffer modules are unchanged.

That addition proves only a stack effect. Pairing and GS authority
must also be bound by the new operation's original compiled text and
the normal fixture. The same fixed 65536 stack, threefold bound and
4096 reserve apply; no new component bound has yet been measured.

## Qualification still required

Before this draft can produce a qualified hardware component, the
next isolated qualification must:

- Measure authoring shape under the unchanged limits and retain all
  complete input identities.
- Use the qualified predecessor only as a Core-HIA bootstrap producer;
  the b610 compiler does not recognize this new subject header.
- Rebuild the new native compiler through identical generations with
  empty PATH and reread every generated compiler.
- Reproduce the complete original 37 kernel/selector objects and the
  existing typed ABI subjects byte for byte under their old headers.
- Prove new metadata, six-word ABI, exact operation typing/effects,
  old-header refusal and no allocator/import dependencies.
- Compare the original new primitive text with an independent normal
  GNU specification, without executing any modified instruction object.
- Exercise only normal, allocated-buffer CPL0 configurations for the
  original new SET object, with independent before/after hardware
  observations and a complete whole-image stack proof.

No compiler, repository script, subject, privileged instruction or guest
was executed while creating this draft. No fault, invalid-memory or
protected-memory probe is proposed. Task authority, selector exceptions,
asynchronous entry, default syscall 158 and full Linux acceptance remain
unqualified.
