# Native import-start owner

This successor component moves the ordinary prepare-then-import decision from
the disk-init assembly into HIA. It calls the complete, unchanged
`native_disk_init_import_prepare` provider, compares its full 64-bit return with
zero, and calls the complete, unchanged `ext2_vfs_import` provider only after
that comparison succeeds. Every nonzero preparation result and every importer
result is returned without truncation or replacement. The caller has no
privileged operations and uses the existing released
`hepta.hia.program.compact.v1` profile. Preparation retains its original
disjoint producer; the ext2 importer retains its original subviews producer.

## Source derivation and frame budget

The initial source at `5ef5eadcb69b38609e2066ecf2e33da772d1dc32` is preserved
byte-for-byte in `tests/fixtures/disk_init_import_start_5ef5.hepta` (2,249 bytes,
SHA-256 `236f13010af7d6520bb47746ac583873559882b6ec617776d54e4b8185ae9615`).
`tools/author_disk_init_import_start_compact.py` derives the successor from
those exact blocks. It moves the original three shape checks into the
sequential preparation helper and gives that helper the same three public
roots. The entry calls it, compares its complete `u64` result with zero, and
then uses the original importer and refusal blocks without changing their
bytes. Inverse transformations check the moved shape and loan blocks and the
entry's renamed captures. No shape operation, provider call or return guard
is removed.

The initial disjoint caller's actual three-object stack gate failed: the
coordinator required 67,792 bytes under the existing policy. The unchanged
importer by itself required 64,192 bytes. Both results and the original
objects remain evidence of that failed candidate. The successor has fourteen
entry SSA values (maximum index 13). The released compact layout therefore
predicts a 320-byte private entry frame and a 64-byte public wrapper. Combining
these with the observed original importer predicts a 65,440-byte requirement;
the native gate must establish the actual linked bound before qualification.
The 65,536-byte capacity and the policy are unchanged.

The caller binds the already released compact lock at
`compatibility/hia-compact/toolchain-lock.json`, SHA-256
`7bf317594c28c466d557713f909d3428eee7b74e1bba3b562f3edc1f3c61b6ac`,
and compiler SHA-256
`cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`.
The original 53-file source-map digest is
`7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`.
The [released compiler evidence](native-hia-compact.md) belongs to its own
qualification; this consumer requires an independently validated released
compiler directory and its own original-provider graph. No additional
compiler profile or executable patch is introduced.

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

`tests/disk_init_import_start_build_support.py` rebuilds the original preparation
and importer baselines, emits each consumer graph object twice with an empty
`PATH`, and compares both provider objects against those original baselines.
The ten subject-object compiles and three native admission calls retain the
original gates. The independent compact frame observer decodes the complete
caller text, checks private and public frames, binds argument/result addresses,
and compares the complete call inventory. Saved verification repeats source,
producer, object, loaded text, ABI, gate-output and stack checks.

```sh
python3 -I -S -B tests/disk_init_import_start_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --subviews-compiler-dir build/link-subviews-compiler \
  --compact-compiler-dir build/compact-compiler \
  --output build/disk-init-import-start-native

python3 -I -S -B tests/disk_init_import_start_build_support.py \
  --verify-only build/disk-init-import-start-native/report.json
```

Host qualification must include independent expected complete roots, canaries,
disjoint allocation intervals, high-word length and return-value controls,
provider refusal ordering, root reuse, and independent saved-observation
replay. Controlled provider images are separate from the original-provider
graph and must never be reported as original provider executions.

At the compact source checkpoint, source derivation, all 186 source bindings
and the original 53-file compact source-map comparison passed. This checkpoint
records zero native compiles, subject entries and guest executions. Fresh
released compiler reproduction, the new consumer native gate, host
qualification, production binding, full runtime boot-stack proof and guest
execution remain pending. The running runtime100 candidate is unchanged.
The original snapshot provider and
its full-width success guard remain outside this ordinary component. The
released bootcall profile does not admit that snapshot or syscall-setup
terminal, so this component does not claim such a privileged import.
