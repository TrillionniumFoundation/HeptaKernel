# Native page staging with a private reply tail

`src/x86_vfs_user_staging.hepta` supplies the two fixed-size native copies
needed to connect the existing 4096-byte guest user window to a real
4192-byte kernel arena. The arena contains a 4096-byte data prefix followed
by a separate 96-byte reply workspace. Both exports use the existing locked
borrowed-view compiler; this module does not require the new subview profile.

| Export | Read-only source | Mutable destination | Successful effect |
| --- | ---: | ---: | --- |
| `native_vfs_user_stage_in` | 4096 bytes | 4192 bytes | Copy the user page into the arena prefix; preserve the reply tail |
| `native_vfs_user_stage_out` | 4192 bytes | 4096 bytes | Copy the arena prefix back to the user page; preserve the complete arena |

The actual nonempty spans must be live, stable and disjoint. Both functions
check both exact lengths before any payload access. They return status `1`
for a shape mismatch without changing either span. On success they execute
one native HIA `buffer.copy_range` for exactly 4096 bytes and return `0`.
The source is read-only. No allocation, C runtime import, pointer-length
fabrication or temporary use of user bytes as the reply workspace occurs.

The helper establishes a bounded staging operation. The caller still has to
provide the full arena, retain its tail in kernel-owned storage and arrange
the copies around the chosen owner call. This host campaign does not claim
guest adoption, concurrent user-memory semantics, fault recovery, arbitrary
Linux `copy_from_user`/`copy_to_user`, or complete syscall dispatch. Full Linux
acceptance remains **HOLD**.

## Executed qualification

The native suite compares complete source and destination buffers in 194
cases. It checks both directions across a 9-by-9 length matrix and sixteen
distinct valid contents per direction. The arena tail participates in the
full comparison, including when its pattern differs from the data prefix.

Every case then runs at both a true leading and a true trailing `PROT_NONE`
boundary: 388 calls. The guarded allocator supports the two-page arena and
checks all accessible mapping bytes, including alignment padding. Every
source mapping is read-only. Destinations for refused shapes are read-only
as well. Another 198 malformed-shape calls pass inaccessible pointers for
both spans, including maximum-`usize` lengths, and return `1` without access.
These malformed-span probes do not relax the live, disjoint contract for
successful calls.

Two additional, deliberately restricted host permission probes establish the
tail-access boundary directly. Copy-in runs with the tail page read-only and
checks that its entire contents remain unchanged. Copy-out runs with the
declared tail behind `PROT_NONE`, while the data prefix is read-only, and
successfully copies only the prefix. The latter deliberately does not provide
a fully accessible source span: it is a diagnostic of absence of tail reads,
not a claim that arbitrary invalid borrowed views are supported.

Four separately compiled controls each return normally and produce an exact
wrong result: omit the final copied byte, shift the source offset, overwrite
one reply-tail byte, or bypass the destination-length requirement. The test
checks each specific wrong byte sequence or status, as well as its difference
from the independent model. Crashes and compiler refusals do not count as
successful detection. The original and changed HIA sources and precise diffs
are retained.

Every object is compiled twice with an empty `PATH`, producing identical
bytes. The unchanged native HIA prelink gate admits the one-object,
two-export interface. The gate and actual linker consume the same sealed
memfd snapshot, matched to the compiler output hash. The suite compares the
entire source, linked and loaded native text and rereads original object
evidence. There are no external call relocations or unresolved symbols.

## Reproduction and evidence

```sh
make test-vfs-user-staging \
  HEPTA_COMPILER=/path/to/core/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/locked/borrowed-view-compiler \
  NATIVE_VFS_USER_STAGING_OUTPUT=/tmp/native-vfs-user-staging
```

The output directory must be new. The existing cross-object I/O workflow
also runs this target and retains its artifacts. The local run uses restored,
hash-verified locked compilers and fresh native executions; it is not a
claim of a new local compiler bootstrap or of remote CI success.

The [receipt](../validation/native-vfs-user-staging-20261208/receipt.json)
binds the original report, source inputs, complete observations, native
objects, admitted bundles, linked objects and controls. Every indexed member
of [the originals archive](../validation/native-vfs-user-staging-20261208/originals.tar.xz)
was reread in full and checked against its recorded length and SHA-256.
