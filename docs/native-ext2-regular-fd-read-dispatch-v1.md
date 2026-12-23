# Typed ext2 read and pread64 through descriptor dispatch

## Interface and routing

This module connects the ordinary typed regular-file reader to the existing
descriptor export. It is derived from the capacity-corrected seek owner in
commit 1fd77c93a5f3ecce4b19bc696bec2f17e6b1c502 and the standalone reader in
commit 5e18e34401a9d7c10fb0eb205372b3b6a7161f8a.

The four public exports and their root shapes remain unchanged:
native_ext2_dir_fd_init, native_ext2_dir_fd_open,
native_ext2_dir_fd_dispatch and native_ext2_regular_fd_open_v1.
The owner adds one declared import, native_ext2_regular_read_owner_v1, with
readbuf/mutbuf/mutbuf roots, six register words and read/write/trap effects.

After the existing exact-shape and complete bound-owner checks, lifecycle
numbers 3, 32, 33 and 292 retain their original handlers. Full-width numbers
0 and 17 call the reader before the old descriptor lookup. Other known
operations retain their existing descriptor resolution and handlers.
Unknown full-width operation numbers return ENOSYS before descriptor lookup.

The new private selector returns 1 for read/pread64, 2 for the other known
descriptor operations, and 0 otherwise. It replaces the old private boolean
selector. The module therefore remains exactly 128 functions; it does not
extend the ordinary compiler's function limit.

## Request and observable state

| Request offset | Interpretation |
| --- | --- |
| 0 | Full-width syscall number: 0 for read, 17 for pread64 |
| 24 | Descriptor, normalized to its low 32 bits |
| 32 | Opaque caller argument, never dereferenced |
| 40 | Full-width requested byte count, at most 4096 |
| 48 | Signed 64-bit pread64 offset; ignored for read |

The supplied output root is the ordinary destination buffer. The entire
image is immutable throughout the typed binding lifetime. The context and
output roots must have exactly 1,336,192 and 4,096 bytes, respectively.

Read consumes the shared open-file-description position. It publishes only
the returned output prefix, then performs one original cursor/generation
transaction. Aliases observe the new shared position. Pread64 uses its
explicit position and preserves the entire context, including all cursor,
generation and mirror bytes. Empty reads and EOF preserve every root.

The reader validates the complete requested mapping before output stores,
including sparse zero ranges and direct, single-, double- and triple-indirect
blocks. A later invalid block therefore cannot expose a copied prefix.
All refusals preserve complete image, context and output buffers. The
standalone reader contract specifies count, signed-position and terminal
generation ordering.

## Deliberate error-order change

Negative pread64 offsets return EINVAL before descriptor lookup and kind
inspection, after the unchanged outer shape/owner checks. This includes
negative offsets combined with invalid descriptors, directory bindings or
unbound memory descriptors. Previously, operations 0 and 17 reached the
unsupported-operation branch after lookup. Tests must name and version those
obsolete expectations explicitly.

For nonnegative offsets, invalid descriptors still return EBADF. Directory
bindings return EISDIR and unbound kind-1 memory descriptors return EOPNOTSUPP.
Unrelated seek, metadata, enumeration, close, duplication and flag behavior
retains the exact prior function bodies.

The compatibility matrix versions the following named old expectations.
All roots in these refusal fixtures remain unchanged.

| Prior fixture | Previous result | Routed result | Reason |
| --- | --- | --- | --- |
| route-directory-17 | EISDIR | EINVAL | Negative pread offset precedes kind inspection |
| route-regular-17 | EOPNOTSUPP | EINVAL | Negative pread offset precedes kind inspection |
| kind3-unsupported-io-0 | EOPNOTSUPP | EINVAL | Full-width read count exceeds the supported output bound |
| kind3-unsupported-io-17 | EOPNOTSUPP | EINVAL | Negative pread offset |
| unknown-nr-1 | ENOSYS | EBADF | Write is already a known owner operation; invalid descriptor |
| unknown-nr-18 | ENOSYS | EBADF | Pwrite is already a known owner operation; invalid descriptor |
| unknown-nr-8 | ENOSYS | EBADF | Seek is already a known owner operation; invalid descriptor |

The last three names originate in the standalone-reader matrix. They describe
operations unknown to that standalone provider but already known to the
retained owner dispatcher. Full-width numbers with additional high bits keep
the owner's existing unknown-number behavior.

## Derivation and verification

tools/author_ext2_regular_fd_read_dispatch_v1.py pins the complete parent
source, ABI and author, plus the standalone provider source, ABI and author.
It replaces only the dispatch function and private selector. All 126 other
complete functions must remain identical. Removing the additional import
and reversing both complete function changes must recover every parent byte.

The author also checks the unchanged ordinary limits of 128 functions,
1,536 blocks and 8,192 nonempty indented IR lines. The generated source has
128 functions, 595 blocks and a conservative 3,852-line instruction bound.

Source tests and model checks are distinct from machine execution. The new
composition requires a fresh seven-object build, relocation validation,
unchanged ordinary ABI gate and all eleven export stack checks. The proposed
composition has 18 ABI records, seven external relocation sites and 5,984
metadata bytes. The earlier standalone-reader or seek stack result does not
qualify this changed dispatch call graph.

The ordinary supplied-buffer contract remains the execution scope. Default
kernel syscall adoption, faultable user copy, concurrent descriptor ownership,
physical image lifetime and full Linux acceptance remain separate open work.

## Stack revision after the first linked graph

The first routed graph completed all eleven export analyses, but its replay
entry required 65,824 bytes under the existing 65,536-byte policy. Its complete
body bound was 20,568 bytes. Probe reached 65,536 and dispatch required 60,448.
The original failed graph is retained at
[objects-r1-refused](../validation/native-ext2-regular-fd-read-dispatch-v1-20261222/objects-r1-refused/README.md).

This revision reduces only the dispatcher's pure directory-error decisions.
By the time kind 2 reaches that branch, earlier full-width routing has already
returned for read, pread, lifecycle, getdents, fstat, seek, fcntl and unknown
numbers. The remaining set is exactly {1,18,19,20,77}. Number 19 returns EISDIR,
77 returns EINVAL, and 1/18/20 return EBADF. Three old blocks become two,
removing fourteen SSA definitions and one block parameter while preserving
all buffers, visible results and error order. Kinds 1/3 still use EOPNOTSUPP;
bad descriptors and high-bit aliases retain their earlier checks.

The author first reconstructs and binds every byte of the original routed
source, then applies this exact block transformation. Reversing it recovers
the complete original routed source before the existing inverse recovers
the seek parent. All 126 other complete functions, imports and public root
shapes remain unchanged. Source-count reductions do not establish recovered
machine stack; the revised graph requires fresh all-export measurements under
the unchanged policy.
