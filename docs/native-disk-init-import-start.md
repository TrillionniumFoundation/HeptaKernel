# Native import-start owner

## Main integration and compiler source custody

The compact HIA body, original disjoint fixture, ABI, finite host model, C
observer and original host harness are restored from the final standalone source
at `54c39e4e3efd6813d023f5a33854c56c48453d67`. The complete earlier R3 campaign
belongs to source `504b3ec9ead0dab4409fd79b713c9d28b57a6758`; its 2,600 attempts
are historical evidence, not fresh main-line executions. The production runtime
entry point and default image remain separate from this standalone target.

On main `ba1e508cefbb831e3c1c736af154e9bc4e0890d7`, the current
`tools/check_disk_init_boot_stack.py` differs from the compact compiler's frozen
release input. All other 52 release inputs match. The original compact validator
correctly rejects using the current kernel tree as its historical source tree.
Changing the runtime checker must not silently change the source identity of an
already released compiler, and reverting that checker would lose current runtime
support.

The builder therefore accepts an explicit `--compact-source-root`. The helper
`tools/qualified_compact_source.py` authenticates the original complete 53-file
map and lock against the public release at
`58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07`. It copies those 53 inputs and the
unchanged lock into `compact-release-source` inside the new native output.
The unchanged original validator runs in an isolated Python subprocess whose
module file and root both match that snapshot. Every original validator
assertion, all four compiler executable hashes, the complete qualification
artifacts and recorded tool identities remain required. Neither the lock nor
an existing compiler report is rewritten.

The consumer's source record independently retains the current main stack
checker. Its actual complete three-object graph is measured with that current
checker and the existing 65,536-byte, `3 * (C + 8) + 4096` policy. Native reports
bind both the original release root and retained release snapshot, alongside the
current consumer source inputs, compiler binaries and graph. Saved verification
rechecks both source domains. The original release root and qualified compiler
directory remain read-only dependencies of that replay.

### Restore the exact public release source

Given a qualified compact compiler directory, the following restores only the
locked 53 release inputs and lock into a fresh Git checkout. The map is
authenticated before it determines the sparse paths. Run this from the current
HeptaKernel repository root, replacing the two arguments with absolute paths:

```sh
python3 -I -S -B - /absolute/compact-compiler /absolute/new-compact-source <<'PY'
import pathlib, subprocess, sys
sys.path.insert(0, str(pathlib.Path('tools').resolve()))
import qualified_compact_source as release
compiler, destination = map(pathlib.Path, sys.argv[1:])
_, paths = release.source_map(compiler)
assert not destination.exists()
subprocess.run(['git', 'init', str(destination)], check=True)
def git(*args, **kwargs):
    return subprocess.run(['git', '-C', str(destination), *args], check=True, **kwargs)
git('remote', 'add', 'origin', 'https://github.com/TrillionniumFoundation/HeptaKernel.git')
git('config', 'remote.origin.promisor', 'true')
git('config', 'remote.origin.partialclonefilter', 'blob:none')
git('fetch', '--filter=blob:none', '--depth=1', 'origin', release.RELEASE_COMMIT)
git('sparse-checkout', 'init', '--no-cone')
git('sparse-checkout', 'set', '--no-cone', '--stdin',
    input=''.join('/' + name + '\n' for name in sorted({*paths, release.LOCK_NAME})), text=True)
git('checkout', '--detach', release.RELEASE_COMMIT)
release.inspect(compiler, destination)
print('All 53 original release inputs and the original lock match.')
PY
```

The top-level Makefile exposes the independent consumer and saved-replay
targets:

```sh
make test-native-disk-init-import-start \
  HEPTA_COMPILER=/absolute/core/native-compiler \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/disjoint-compiler \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR=/absolute/subviews-compiler \
  HEPTA_COMPACT_COMPILER_DIR=/absolute/compact-compiler \
  HEPTA_COMPACT_SOURCE_ROOT=/absolute/new-compact-source
make verify-native-disk-init-import-start
```

Both output directories must be new for an execution. Saved verification uses
the existing directories and adds no subject calls. The native and host results
for the restored main consumer are recorded separately with their exact source
and execution identities.

## Native behavior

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
  --compact-source-root .toolchain/compact-source \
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
