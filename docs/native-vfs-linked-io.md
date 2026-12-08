# Native cross-object execution-pin I/O

The three-object composition uses the existing locked borrowed-view compiler
to call the sequential and positional native owners from one HIA dispatcher.
The public export is `native_vfs_linked_io_dispatch`. Its three synchronous
views are exactly `readbuf request128`, `mutbuf user4096` and
`mutbuf state9024`, returning a u32 that carries the original signed syscall
result. The caller must provide valid stable views and keep each mutable range
disjoint from the other arguments.

The dispatcher checks all lengths before any load. A malformed shape returns
`EIO` without accessing contents. It reads the complete captured syscall number,
routes 0/1 to `vfs_exec_io_syscalls` and 17/18 to
`vfs_exec_pio_syscalls`, and returns `ENOSYS` for other values without reading
user or state bytes. It does not implement file effects itself.

## Native compilation and linking

`tools/build_hia_vfs_linked_io.py` changes only the profile header and export
declaration of each production provider. Every original provider function body
remains byte-for-byte the same HIA source. The native compiler emits three ELF
objects with five typed ABI records and two actual PLT32 call relocations.
The existing native HIA prelink gate admits that complete bundle before GNU
`ld` resolves the calls.

The build records exact sources, compiler identities, two empty-PATH identical
compilations per object, interface metadata, the gate result and every relocated
text span. The linked-text observer allows only the declared rel32 operands to
differ from their object text, and reads back the complete loaded code. There
is no host callback or Python file implementation on the imported-call path.

A fresh output directory is mandatory. With the original Core compiler and
already qualified borrowed-view compiler available:

```sh
make build-vfs-linked-io \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler

make test-vfs-linked-io \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler
```

The dedicated workflow reproduces the fixed Core, kernel producer and
borrowed-view compiler, then runs the actual host campaign. A workflow
definition or queued run is not a passing CI result.

## Local host observations and recovery scope

The completed local r2 host campaign reported:

| Observation | Count |
| --- | ---: |
| Complete request/user/state comparisons | 2,957 |
| Independent Python inode/OFD-model comparisons, within the campaign above | 1,424 |
| Persistent-state calls interleaved between the two providers | 169 |
| Protected-memory calls | 75 |
| Actual Linux syscall comparisons | 2,700 |
| Incorrect routers detected with the real providers | 5 |
| Additional routing-only probe detecting truncated syscall selection | 1 |

Linux comparisons comprise 432 sequential calls, 108 error-order calls and
2,160 positional calls. These are the existing bounded valid-input contracts;
they do not establish general user copying, concurrent file ownership or all
Linux semantics.

The low-32-bit router mutation is deliberately recorded as redundant refusal
when composed with the real owners: those owners independently reject an
unsupported full-width number. A separate pair of native routing-only probe
providers, which merely return distinguishable values, detects the mistaken
import selection. That probe is not counted as independent file semantics.

The first development run completed its operational checks but failed a new
audit assertion that incorrectly required an import swap to change unrelocated
text. The corrected assertion checks the changed object and actual linked
caller code. The original failure was not relabeled. Gate-to-link object
hardening was not applied in that historical r2 run; the later completed
snapshot qualification is recorded separately below.

The execution filesystem became full and then offline before original reports
and raw evidence could initially be archived. The four published source/test
files were recovered from their exact write history and each matched its r2
input hash. After the environment recovered, the complete original r2 output
directory was restored and archived. The
[archive recovery receipt](../validation/native-vfs-linked-io-20261208/archive-recovery.json)
binds the original report and all 622 regular artifact files to
[host-r2-artifacts.tar.gz](../validation/native-vfs-linked-io-20261208/host-r2-artifacts.tar.gz).
Every archived member was read back and matched by complete bytes, length and
SHA-256. The adjacent index preserves all relative paths and identities.
The earlier recovery summary is retained as the historical source-only record;
its missing-original-evidence limitation is now resolved. Recovery itself adds
no native executions or whole-kernel acceptance credit.

## Immutable objects between admission and linking

The later object-binding change closes the reread gap described in the original
r2 history. `tools/hia_object_snapshot.py` takes one snapshot of every compiler
output and places it in a Linux memfd sealed against writes, resizing and seal
removal. The native HIA gate, ABI observer and GNU linker consume that same
snapshot. The linker inherits only the explicitly passed snapshot descriptors;
it does not reopen the original object paths. The build also compares the
snapshot hashes with the recorded compiler outputs and checks the original
evidence paths after admission and linking. The complete relocated and loaded
text observers remain enabled.

`make test-hia-object-snapshot` runs the real native gate and links real HIA
objects. Its normally returning constant providers distinguish the admitted
object from another compiled object with the same public ABI; these probes
establish object identity, not file semantics. The campaign checks a changed
compiler output, a change after admission, a transient path change while the
linker runs, and six refused writes/resizes of sealed inputs. The original
linked-I/O campaign separately checks the actual file providers and Linux
comparisons. Retained results and the initial Python constant-availability
failure are in `validation/native-object-binding-20261208/`.

This is an object-custody check. It does not prove compiler correctness,
arbitrary object provenance or general memory ownership. It requires Linux
memfd sealing and has no mutable-path fallback.

## Subsequent guest and Linux ABI composition

The initial publication had **no completed guest campaign for the linked
dispatcher**: the independent actual-exec fixture was still being implemented
when execution storage failed. A subsequent
[cross-object actual-exec campaign](native-vfs-linked-io-guest.md) now qualifies
the linked dispatcher itself on PC and Q35. Six runs comprise two normal
executions and four detected compiled controls; the normal pair observes 142
raw captures and 38 native I/O calls, including 32 after real file exec.
The static guest linker and its native gate consume the same sealed object
snapshots. This adds bounded composition evidence, not whole-kernel closure.

The original owners and this dispatcher intentionally retain their existing
full-width syscall-number contract. That contract differs from Linux x86-64
entry, which sign-extends the low 32 bits before dispatch. The pinned
[entry_SYSCALL_64 source](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/entry_64.S)
and [syscall_get_nr](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/syscall.h)
establish that rule. A local raw Linux probe returned EBADF for both syscall 17
and `(1 << 32) | 17` with FD -1. The subsequent
[Linux I/O adapter](native-linux-vfs-io.md) and
[common raw-frame snapshot](native-linux-vfs-entry.md) now implement that
normalization outside the retained providers. The
[combined snapshot/I/O guest](native-linux-vfs-combo.md) qualifies their joint
use before and after real exec. This original three-object dispatcher keeps
its full-width contract and can receive the already canonical number.

The [checked-subview compiler](native-hia-checked-subviews.md) subsequently
enabled the [unified VFS router](native-linux-vfs-replacement.md) to import
this complete three-object I/O bundle alongside the other retained providers.
The latest host bundle has nine objects, seventeen ABI records and eight
relocations, with exact 224/4192/9024 root lengths and a full u64 result.
Its twelve routed numbers remain bounded syscall subsets. Immutable object
snapshots and unchanged provider bodies remain required throughout the links.

Actual execution is recorded separately: the
[original unified guest r6](native-vfs-unified-router.md) uses the earlier
eight-object router plus two helpers, while the
[replacement guest](native-vfs-unified-replace.md) uses the nine-object router
plus those helpers and exercises dup2/dup3 after exec. Their respective
eight-run and ten-run receipts preserve distinct source/object identities;
neither retroactively changes the original linked-I/O campaign's evidence.

General faultable copying, arbitrary process and memory ownership, full
syscall dispatch, remaining assembly entry/transport, all architectures and the
other whole-kernel requirements remain open. Full Linux acceptance is **HOLD**.
