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
caller code. The original failure was not relabeled. The later gate-to-link
object-reread hardening proposal was not applied before the worker outage and
is not represented as tested code in this publication.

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

## Remaining guest and Linux ABI work

This publication has **no completed guest campaign for the linked dispatcher**.
The independent actual-exec guest was still being implemented when execution
storage failed. Existing separate owner guest results do not qualify this new
linked composition.

The original owners and this dispatcher intentionally retain their existing
full-width syscall-number contract. That contract differs from Linux x86-64
entry, which sign-extends the low 32 bits before dispatch. The pinned
[entry_SYSCALL_64 source](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/entry/entry_64.S)
and [syscall_get_nr](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/syscall.h)
establish that rule. A local raw Linux probe returned EBADF for both syscall 17
and `(1 << 32) | 17` with FD -1. A separate request-normalization component is
being prepared; it has not been adopted here.

General faultable copying, arbitrary process and memory ownership, full
syscall dispatch, remaining assembly entry/transport, all architectures and the
other whole-kernel requirements remain open. Full Linux acceptance is **HOLD**.
