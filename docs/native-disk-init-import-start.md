# Native import-start owner

This successor component moves the ordinary prepare-then-import decision from
the disk-init assembly into HIA. It calls the complete, unchanged
`native_disk_init_import_prepare` provider, compares its full 64-bit return with
zero, and calls the complete, unchanged `ext2_vfs_import` provider only after
that comparison succeeds. Every nonzero preparation result and every importer
result is returned without truncation or replacement. The caller has no
privileged operations and uses the published disjoint compiler profile.

## Authority and storage

The public roots are a 4,194,304-byte immutable disk image, a 619-byte exclusive
control buffer, and the existing 9,024-byte exclusive unpublished VFS state.
All three roots must be complete, stable, and physically disjoint. The control
buffer has two independently bounded regions: the existing 512-byte runtime
root and a 107-byte request copy. HIA ends the runtime mutable loan before it
borrows the request as read-only. No new owner spans the intervening PMM,
anonymous-memory, paging, descriptor, or stack authorities.

The production storage proposal explicitly allocates the request copy in the
existing padding immediately after `exec_fetch_context_end`, before the next
4 KiB alignment. The canonical request remains in `.rodata`. Qualification must
bind all 107 copy bytes to that original canonical request, prove every old
object offset is preserved, and permit only those 107 bytes to change in the
data section. The new root is 619 bytes; the published runtime root remains
512 bytes. The new request has a different address, which is an explicit
contract change. A claim that the complete data section is unchanged would be
incorrect.

No content is read, written, or passed to a provider until all three root
lengths match. A shape refusal returns full `u64(-22)` and preserves all roots.
The original preparation provider still owns phase 4 and wrapping the import
count. Import refusal retains those preparation publications and preserves the
canonical state according to the original importer contract. There is no
rollback or altered errno classification. The disk and request copy remain
unchanged on every normal return.

## Qualification scope

The component graph contains one new caller and the two complete original
providers: three objects, five ordinary ABI records, two external call sites,
and three exported functions. The mandatory native gate keeps capacity 24.
All three exports require complete text and ABI binding and independent stack
measurement with the original 65,536-byte capacity and `3 * (C + 8) + 4096`
policy. A standalone component result is not a whole-runtime proof.

Host qualification must include independent expected complete roots, canaries,
disjoint allocation intervals, high-word length and return-value controls,
provider refusal ordering, root reuse, and independent saved-observation
replay. Controlled provider images are separate from the original-provider
graph and must never be reported as original provider executions.

At the initial source checkpoint, native build, host qualification, production
binding, full runtime boot-stack proof, and guest execution are pending. The
running runtime100 candidate is unchanged. The original snapshot provider and
its full-width success guard remain outside this ordinary component. The
released bootcall profile does not admit that snapshot or syscall-setup
terminal, so this component does not claim such a privileged import.
