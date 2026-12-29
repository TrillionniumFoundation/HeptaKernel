# ext2 typed openat through the bounded string provider

`native_ext2_typed_openat_string_v1` keeps the complete parent-aware ext2
openat implementation and routes captured-path termination scanning through
the existing `native_linux_strnchr_v1` native provider.

The public entry still accepts an immutable ext2 image, the original mutable
openat context and a read-only path view of exactly 4,096 bytes. It returns
the original descriptor or the original unsigned representation of a negative
errno. The context shape and binding, syscall number, supported flags and FD
capacity are admitted before path capture. The provider receives character
zero and count 4,096. A missing terminator returns the existing
`-ENAMETOOLONG`; an empty string continues through the existing `-ENOENT`
branch.

## Preserved semantics

The derivation is checked against the complete frozen v2 source, whose Git
blob is `ff50198f4ad3a1f6dc05b438770b672b5a7b6bec`. Of its 53 functions, 51
remain byte-identical. Only the public symbol and the body of
`top_capture_v1` change. Removing the added import, restoring the previous
helper and restoring the old public name must reproduce the complete v2 bytes.

The caller therefore retains its original error priority, relative-dirfd
admission, per-component type and length checks, root-clamped `..`,
nonroot parent-record validation, inode admission, directory publication,
regular-file publication, FD ownership and mutation boundaries. The new
source does not replace those rules with a string helper.

The entire six-export string provider is included, with its original Git
blob `c0a18ef3c9fca067d7a01bdfbb6ce15eb36b4931`. The original linear ext2
directory provider is included unchanged.

| Native graph | Objects | Exports | ABI records | External relocations |
| --- | ---: | ---: | ---: | ---: |
| String-backed candidate | 3 | 8 | 10 | 2 |
| Frozen v2 control | 2 | 2 | 3 | 1 |

## Qualification

The build helper compiles every unique source twice under an empty PATH and
requires identical object bytes. The same byte-identical linear-provider
object participates in both graphs. Both graphs pass the existing ordinary
native prelink gate using sealed immutable descriptors; the prelink capacity
remains 24. Link validation checks all executable text bytes, every declared
rel32 change, all exports, and complete ABI metadata before loading a subject.

The native campaign exercises the complete public entry, including all
parent-v2 cases and the retained parent-free v1 cases. Added capture cases
cover NUL positions 0, 1, 5, 12, 22, 63, 255 and 4,095, a missing terminator,
invalid view sizes, error priority and ignored bytes after the first NUL.
Every input root, output root and surrounding mapping is compared with the
independent existing semantic reference and with the freshly compiled v2
implementation.

A separate protected process places the inaccessible page immediately after
the NUL byte at each of those eight positions. The public view still declares
4,096 bytes. Both implementations must complete without reading the
inaccessible suffix and must preserve the expected complete roots and guards.
This catches accidental scans beyond the first terminator.

The existing stack analyzer checks every candidate export and both control
exports, with a fixed 65,536-byte budget, minimum capacity multiple 3 and
4,096-byte reserve. No larger budget is introduced for this component.

The saved replay reconstitutes and compares complete input/expected/observed
bytes and reruns static object, link and stack checks. Native library loading,
subject compilation, linking and gate execution entrypoints are blocked.
Host disassembly is still permitted for the saved ELF stack analysis. Ten
altered-count, scope, return and root observations must be rejected.

## Reproduction

The optional make fragment is `tools/ext2_typed_openat_string_v1.mk`.
Pass qualified original compiler paths explicitly:

```sh
python3 -I -S -B tools/author_ext2_typed_openat_string_v1.py --check
python3 -I -S -B tests/run_ext2_typed_openat_string_v1_native.py \
  --core-compiler /qualified/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /qualified/views \
  --disjoint-compiler-dir /qualified/disjoint \
  --output /fresh/openat-string
python3 -I -S -B tests/test_ext2_typed_openat_string_v1_replay.py \
  --report /fresh/openat-string/report.json \
  --output /fresh/openat-string-replay.json
```

The output directory must be new. The checked-in validation archive records
the actual new run after execution-host recovery; it does not reuse the
unavailable earlier run's evidence. This qualifies an ordinary native
component. Guest execution, installation into the production runtime and
full Linux-kernel replacement remain unclaimed.
