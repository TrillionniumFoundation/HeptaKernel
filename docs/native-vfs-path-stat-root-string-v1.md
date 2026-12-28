# Resident stat/lstat caller using the HIA string provider

`src/x86_vfs_path_stat_root_string_v1.hepta` is a complete parallel version of
the existing resident `stat`/`lstat` owner. Its pathname capture calls the
qualified `native_linux_strnchr_v1` implementation. The original owner remains
byte-for-byte unchanged.

The public entry is `native_vfs_path_stat_root_string_v1(q, user, state)`.
Its ordinary borrowed roots have exact lengths 224, 4096 and 9024 bytes, and
the mutable user root is disjoint from the read-only request and state roots.
The result and syscall 4/6 behavior retain the original owner's contract.

## Exact migration

The complete original has 28 functions. The public body changes only its
exported name; 26 private functions remain byte-identical. Only
`pstr_path_capture_name` replaces its three byte-scanning blocks. The author
checks complete recomposition and an inverse that restores every original
source byte. No native machine code is authored by the Python generator.

After the original pointer check, capture borrows the remaining portion of
the 4096-byte user page as a read-only view. It searches for byte zero with
count 64, ends the loan, and applies these original results:

| Provider result | Original caller result |
| --- | --- |
| NUL offset 1 through 63 | Captured length, then unchanged resolution |
| NUL offset 0 | `-ENOENT` (`-2`) |
| No match within 64 bytes | `-ENAMETOOLONG` (`-36`) |
| A required next byte lies beyond the page | `-EFAULT` (`-14`) |

The bounded provider returns an offset rather than a native pointer, with
`UINT64_MAX` for no match and sign-extended `-256` for a required out-of-view
read. A NUL at position 63 succeeds; a NUL at position 64 is not read. When
fewer than 64 bytes remain, an unterminated name produces `EFAULT`. Exactly
64 available nonzero bytes produce `ENAMETOOLONG`. The complete existing
graph, namespace and execution-pin validation, error ordering, slash handling
and output serialization remain in the caller.

This is a two-object native graph: the complete migrated owner and the
complete six-export `linux_string_span_v1` provider. The caller imports one
function through one `R_X86_64_PLT32` relocation. The ordinary native prelink
gate admits eight ABI records, with capacity still 24. Every byte of both
objects' executable text and metadata is bound to the linked ELF, including
the resolved call and allowed alignment padding. Complete linked text is
48,766 bytes. Executable libraries are loaded through sealed Linux memfds.

## Stack and actual execution

The original owner is independently compiled with the qualified Views
compiler. The candidate and provider are compiled with the qualified Disjoint
compiler. Every subject compilation is repeated and byte-identical with an
empty `PATH`; the original and new native libraries both execute on each
ordinary test input.

| Whole linked owner entry | Body bound | Required capacity | Capacity |
| --- | ---: | ---: | ---: |
| Original resident stat/lstat owner | 9,752 | 33,376 | 65,536 |
| Owner with complete HIA span provider | 9,752 | 33,376 | 65,536 |
| Change | 0 | 0 | 0 |

The existing machine-code policy computes `3 × (body + 8) + 4096`. The
analysis follows the complete linked call graph. This qualifies the ordinary
owner graph; a future default-runtime adoption still requires its enclosing
runtime graph and boot qualification.

The final 2026-12-28 host campaign passes **28,449 production caller entries**
and **28,449 independently compiled original-owner entries**. Both are checked
against the existing independent Python root-stat model. The matrix retains
every input of the original path-stat tests, all root-stat fixtures, and
9,248 combinations of syscall number, pathname offset and terminator position.
It covers all resident file sizes 0 through 4096, descriptor occupancies,
execution-pin states, overlapping pathname/output intervals, invalid roots,
high syscall bits and error precedence. Complete roots and prefix/suffix
canaries are compared at all eight byte alignments across the catalog.

The saved binary journal retains actual initial images and both actual final
images. It compares 1,156,032,369 bytes across 256,041 complete allocation
observations. Compression preserves these bytes; saved replay reconstructs
the catalog without relying on native output for expected results.

A separate process passes **146 additional production entries** and the same
number of original-owner comparisons. Thirty malformed, full-width view
shapes use inaccessible memory. The other 116 calls place complete roots
against real `PROT_NONE` end pages, with request and state mappings read-only.
Their complete mapping bytes, canaries and results are reconstructed in replay.

Four separately compiled incorrect callers are executed once each. Counts 63
and 65, mapping page exhaustion to `ENAMETOOLONG`, and mapping a full 64-byte
unterminated name to `EFAULT` all produce observed mismatches. These control
entries are separate from production totals and cannot qualify as production.
Eight saved-replay tests cover the original evidence and reject altered
return records, truncation, graph bindings, stack budget, execution scope,
incorrect-control promotion and unrelated original-body changes.

## Reproduction

Use a fresh output directory and qualified compiler directories:

```sh
make -f tools/vfs_path_stat_root_string_v1.mk test-vfs-path-stat-root-string-v1-native \
  PYTHON=python3 \
  VFS_PATH_STAT_STRING_CORE_COMPILER=/absolute/profiles/core/native-compiler-rebuilt-2 \
  VFS_PATH_STAT_STRING_DISJOINT_DIR=/absolute/profiles/disjoint \
  VFS_PATH_STAT_STRING_VIEWS_DIR=/absolute/profiles/views \
  VFS_PATH_STAT_STRING_OUTPUT=/absolute/fresh/stat-string
make -f tools/vfs_path_stat_root_string_v1.mk verify-vfs-path-stat-root-string-v1-native \
  PYTHON=python3 VFS_PATH_STAT_STRING_OUTPUT=/absolute/fresh/stat-string
make -f tools/vfs_path_stat_root_string_v1.mk test-vfs-path-stat-root-string-v1-replay \
  PYTHON=python3 VFS_PATH_STAT_STRING_OUTPUT=/absolute/fresh/stat-string
```

The source binding, host evidence and stack bounds qualify this complete
parallel ordinary caller. This host campaign does not select a default image
or claim a guest boot. Linux acceptance remains `HOLD`; the existing resident
namespace restrictions and lack of general traversal or symbolic links remain
the original owner's scope.
