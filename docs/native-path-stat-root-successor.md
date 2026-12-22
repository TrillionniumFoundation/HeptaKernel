# Root-path metadata successor components

The successor connects ordinary-page `stat` and `lstat` to the separately verified
root-path metadata owner while retaining the existing 101-object production
ancestor. This directory's component evidence covers two actual native objects
and their source derivation. Image integration, the final stack bound and
privileged guest execution are separate gates.

## Two-object interface

| Component | Export | Native profile | Metadata | Roots in bytes | Imports / rel32 |
| --- | --- | --- | --- | --- | --- |
| Ordinary frame | `native_vfs_frame_path_stat_root_bridge`, `native_vfs_resident_path_stat_root_bridge` | Disjoint, contract 1 | `.hia.abi` | 160, 4096, 13712 | 4 / 6 |
| Active owned frame | `native_disk_init_path_stat_root_owned_frame` | User-view, contract 4 | `.hia.uabi` | 160, 4096, 122880 | 20 / 38 |

The source author regenerates both components from pinned, unchanged predecessor
sources. The ordinary component changes two public identifiers. Its 79 function
bodies have no other changes.

The active component derives from the 31-function owned-getcwd frame. It changes
the public entry name, adds one ordinary import, redirects the existing legacy
VM call to a local selector and appends that selector. All other function bodies
remain byte-identical. Removing precisely these changes restores the complete
predecessor source, including its header and import declarations.

The local selector retains the original VM's shape check before reading the
saved syscall number. Its roots must be exactly 160, 4096 and 81920 bytes. The
low 32 bits of syscall numbers 4 and 6 select the new ordinary frame. That call
uses precisely the original VM ordinary branch's mutable context view
`[65600:79312]`, and ends the borrow before returning the unchanged status.
Every other number calls the original `native_disk_init_vm_frame` terminal.
The shape-refusal and ordinary-borrow blocks are copied from the pinned VM
source; the latter changes only its ordinary callee identifier.

The original owned-path and owned-output selection is untouched. Consequently
the local selector affects calls that reach the existing legacy fallback.
Owned paths and owned output buffers keep their previous metadata/usercopy
paths. The two privileged import names and signatures remain exactly those
accepted by the unchanged User-view compiler; no compiler whitelist is widened.

In a complete successor image, the old 101 objects remain the prefix and these
two objects follow them at zero-based slots 101 and 102. The previous owned
candidate supplies derivation provenance but is not another linked object.
Separate image verification must preserve the old metadata and place the two
new metadata tables in `.hia.abi.path_stat_root` and
`.hia.uabi.path_stat_root`.

## Native compilation and source verification

The 2026-12-22 component run completed four real native compiler invocations:
two per component, using the established Disjoint and User-view compilers with
an empty `PATH`. The repeated ELF output bytes match for each component.

| Component | Complete object bytes | Text bytes | Metadata records | External rel32 |
| --- | ---: | ---: | ---: | ---: |
| Ordinary | 131976 | 128856 | 6 | 6 |
| Owned | 133896 | 124553 | 21 | 38 |

The observer checks complete ELF and metadata geometry, signatures, symbol
bindings, every external call relocation and its multiplicity. The User-view
object uses the unchanged contract-four observer. The build report also binds
the full source closure, captured source bytes, compiler identities and
qualification reports, both compilation outputs and both execution journals.
Saved verification rereads all of those inputs; it performs no compilation or
native function invocation.

Eight source tests passed. They check both complete inverse transformations,
the unchanged privileged import whitelist, damaged selector rejection, exact
shape rejection before any frame read or callback, both low-32-bit routes,
unchanged fallback calls, all supported status returns and loan termination.
A read-tracking test verifies that every file actually read by the complete
source author belongs to the declared build input closure. Selector execution
in these tests is an explicitly bounded Python source walk with observed
callbacks. It receives no native or guest execution credit.

The native build report SHA-256 is
`ff426d915170b998130e29fdc2f009790f4d88ef089ecee51104c0bd1b620825`.
Its recorded remote location and the identities of both compilations are in
`validation/native-path-stat-root-successor-20261222/summary.json`.

## Reproduction

From the repository root, using an unused output directory:

```sh
python3 -I -S -B tools/author_disk_init_path_stat_root_successor.py --check
python3 -I -S -B tests/test_disk_init_path_stat_root_successor_author.py
python3 -I -S -B tests/disk_init_path_stat_root_successor_build_support.py \
  --disjoint-compiler-dir /qualified/disjoint-compiler \
  --user-views-compiler-dir /qualified/user-views-compiler \
  --output /unused/path-stat-root-successor-native
python3 -I -S -B tests/disk_init_path_stat_root_successor_build_support.py \
  --verify-only /unused/path-stat-root-successor-native/report.json
```

The additive Make fragment is
`tools/disk_init_path_stat_root_successor.mk`. An isolated invocation can use
`make -f tools/disk_init_path_stat_root_successor.mk PYTHON=python3` with the
compiler directory variables shown there.

These component results establish source derivation and actual native
compilation. They do not establish a linked production image, stack headroom,
physical ownership, native kernel calls, privileged guest execution or complete
Linux compatibility. Those counters remain zero and full-Linux acceptance
remains `HOLD` in this component report.
