# Directory FD stat owner: pure dispatch predicate candidate

The subsequent [native qualification](native-ext2-dir-fd-stat-owner-stack-v1-qualification.md)
now measures the complete nine-export graph and retains 509 actual host calls
plus a saved-only replay. The original source-only checkpoint below records the
scope before that separate qualification; its derivation and policy are retained.

## Original source checkpoint

This is a source-only candidate derived from the published directory FD stat
owner v1. It moves the existing 32 pure integer/Boolean definitions in the
dispatcher's FD-number classifier into one private function. The original
dispatcher calls that function with the complete 64-bit syscall number and
retains its original final branch.

The candidate has not been compiled or run. Its machine-code stack reduction
has not been measured. It has no new native-gate, subject, privileged, guest, or
default-image qualification. The existing 65,536-byte standalone policy,
three-times capacity multiplier, and 4,096-byte reserve are unchanged.

## Source and interface

The pinned parent is commit
`fc422a8e18893b08ff3708b12af487504cb3dc4f`:

| Parent input | Bytes | Git blob |
| --- | ---: | --- |
| `src/ext2_dir_fd_stat_owner_v1.hepta` | 218,788 | `968c6d28b15852cf169bfad3a0497854e354d4dd` |
| `tools/author_ext2_dir_fd_stat_owner_v1.py` | 24,347 | `becf56a33671b802258bb7875f774d9740b6b480` |
| `compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json` | 15,719 | `133a558cee4d0b426d96cd04dd106d16b4504ca8` |

The author verifies each entire parent by size, SHA-256, and Git blob identity
before deriving the candidate. The older author is a pinned provenance input;
this local transformation does not execute it or replace its historical
qualification.

The candidate source is
`src/ext2_dir_fd_stat_owner_stack_v1.hepta`.
Its public exports remain `native_ext2_dir_fd_init`,
`native_ext2_dir_fd_open`, and
`native_ext2_dir_fd_dispatch`. Each still receives the original
image read view, 1,336,192-byte mutable context, and 4,096-byte mutable output.
The two imports, declared effects, state layout, directory metadata layout,
and all other ABI semantics are unchanged.

The only added function is private:

```text
fn dfo_fd_number_known_stack_v1(fd_number_number:u64) -> (bool) effects() entry(start)
```

It captures one scalar parameter and contains the exact original 32
`const`, `compare.eq`, and
`bool.or` definitions followed by the original Boolean result.
It has no view, memory access, call, side effect, or syscall-number truncation.
The caller replaces those 32 definitions with one Boolean call result. This
removes 31 definitions from the caller's source frame; it does not establish a
particular machine-code frame size.

## Exact preserved behavior

The source-derived route classes are:

| Route before descriptor lookup | Complete 64-bit syscall values |
| --- | --- |
| Original lifecycle branch | 3, 32 |
| Original replacement branch | 33, 292 |
| FD-number classifier | 0, 1, 5, 8, 17, 18, 19, 20, 72, 77, 217 |
| Original unsupported-number branch | Every other `u64` value |

There are 15 accepted values. Their 15 singleton classes and the entire
complement form 16 symbolic partition classes. That count does not mean 16
accepted syscalls.

The independent source interpreter recognizes only the typed grammar used by
the original predicates. Equality to the input denotes a singleton set; Boolean
OR denotes exact set union. The unchanged earlier branches and identical FD
predicate therefore have the same result over all 2^64 input values. The
complement contains 18,446,744,073,709,551,601 values. Supplementary concrete
vectors include neighbors, high-word aliases, 2^32, 2^63, and UINT64_MAX; the
finite vectors are additional checks rather than the full-domain proof.

All original dispatch blocks except the extracted expression remain
byte-identical. This preserves shape validation, bound-state validation,
lifecycle/replacement precedence, unknown-number rejection before FD lookup,
and the original errno blocks. The getdents, cursor commit, and directory fstat
functions remain complete unchanged functions. No second-stage getdents
refactoring is included.

## Source qualification

The generator and tests are:

- `tools/author_ext2_dir_fd_stat_owner_stack_v1.py`
- `tests/test_author_ext2_dir_fd_stat_owner_stack_v1.py`
- `compatibility/native-ext2-dir-fd-stat-owner-stack-v1-abi.json`

From a checkout containing the three pinned parent inputs and these new files:

```sh
python3 -I -S -B tools/author_ext2_dir_fd_stat_owner_stack_v1.py --write --manifest build/owner-stack-source/derivation.json
python3 -I -S -B tests/test_author_ext2_dir_fd_stat_owner_stack_v1.py
```

The source contract requires all of the following:

- The complete original 218,788-byte module is recovered by reversing the
  extraction.
- The complete dispatcher is recovered byte-for-byte.
- All other 120 original functions are byte-for-byte unchanged.
- The new helper is private, pure, and captures only the full-width scalar.
- The public preamble, imports, exports, root shapes, effects, and ABI semantics
  are retained.
- The exact symbolic route partition and supplementary concrete vectors agree.
- Deliberate changes to the predicate, captures, effects, branch/errno, another
  function, module inventory, ABI, or parent bytes are rejected.
- Generation reports survive a JSON round trip without tuple/list drift.

The source-only report records zero new HIA compilers, native gates, subjects,
privileged operations, and guests, and leaves measured stack savings null.
A later fresh ordinary graph must compile this candidate and independently
measure its complete reachable stack before any execution qualification.
