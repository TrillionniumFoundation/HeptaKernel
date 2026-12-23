# Regular ext2 FD owner: pure syscall-number stack split

This independently named source derives from
`src/ext2_regular_fd_stat_owner_v1.hepta`. It extracts the dispatcher's
32 pure classification statements into one private function. It preserves
the original four public exports, two imports, resident buffer layout,
all metadata and lifecycle behavior, and every original error branch.

The candidate is source-only until a fresh native graph is compiled and
qualified. No machine stack reduction, native subject result, privileged
execution, guest boot, or default-image integration is claimed here.

## Exact source and ancestry

The complete parent is 234,822 bytes and 125 functions:

- Commit: `7214931026a01bf012fc6c404e88ed09262f4853`
- SHA256: `ffd62cbb5e5d63e9dd520fe45ff160584263430aa0aa3252f22de1b06495c7f2`
- Git blob: `b3f912a027238b2cd51ac7bbefd2bb78f1393d60`
- Original immutable seven-file packet: `a9f81a78681b61a7deb5953e2240fb78d9d066a4`

The generator pins the complete parent HIA, final parent ABI and final
parent author bytes, which match that commit and packet. The parent author
is provenance data; this generator does not execute it or reproduce its
earlier model counts. The commit's separate documentation clarification
does not alter any of these three program inputs.

The new module contains 126 functions. Its only changed existing function
is `native_ext2_dir_fd_dispatch`; its other 124 complete functions are
byte-identical to the parent. This includes regular-open, both fstat
implementations, typed-row admission, all lifecycle and replacement helpers,
seek, getdents and cursor publication.

The ABI's `source` field identifies this active 126-function module.
`ancestor_source` identifies the exact 125-function parent.
`ancestor_regular_source_inverse` preserves the parent's earlier
directory-to-regular derivation without turning its 125-function count
into a claim about the active module. The active
`regular_v1.full_source_inverse` records the new 125-to-126 derivation.

## Preserved public interface

All four exports retain
`(image:readbuf, context:mutbuf, output:mutbuf) -> u64`,
parameter codes `[6,7,7]`, result code 1, effects code 14 and six
SysV register words:

- `native_ext2_dir_fd_init`
- `native_ext2_dir_fd_open`
- `native_ext2_dir_fd_dispatch`
- `native_ext2_regular_fd_open_v1`

The complete export/import preamble is unchanged. The imports remain
`native_ext2_dir_linear` and `native_ext2_dir_emit_batch`, with their
original parameter/effect contracts and external call sites.

Context remains exactly 1,336,192 bytes and output exactly 4,096 bytes.
The 144-byte metadata prefix, preserved output suffix, ignored resident
pointer argument, immutable mounted-image precondition, canonical state,
typed sidecar and mirror all retain the parent contract. The new predicate
does not inspect or access any of those buffers.

## Source transformation

The original `fd_number` block defines `v115` through `v146` using
only `const`, `compare.eq` and `bool.or`. The generator moves those
exact 32 lines, in the same order and with the same names, into:

```
dfo_fd_number_known_regular_stack_v1(fd_number_number:u64) -> bool
```

The helper has `effects()` and exactly one captured input, the full
64-bit syscall number. It returns `v146`. The caller replaces the 32
definitions with one call returning `v146`, and retains its complete
original final branch to `lookup` or `nosys`.

There are 31 fewer caller definitions at this source site. That is a source
fact, not a measured reduction in stack bytes. A new call can itself affect
code generation. The complete regular owner's reachable stack must be
measured in the later fresh graph under its unchanged stack policy.
No getdents or cursor-commit refactoring is included.

## Complete unsigned 64-bit classification proof

The independent test interpreter accepts a strict typed grammar for
constants, equality and Boolean OR. In symbolic mode an equality denotes
its one true input value and OR denotes exact finite-set union. It parses
the original and extracted expressions independently from complete
function bytes.

The actual source classes are:

| Class | Full-width syscall numbers | Preserved destination |
|---|---|---|
| Earlier lifecycle | 3, 32 | Original lifecycle helper |
| Earlier replacement | 33, 292 | Original replacement helper |
| FD operations | 0, 1, 5, 8, 17, 18, 19, 20, 72, 77, 217 | Original descriptor lookup |
| Every other u64 | Complement of those 15 values | Original ENOSYS branch |

These are 15 accepted singleton classes and one complement class.
The complement contains `2^64 - 15` values. A number with a nonzero
high word is not normalized to a low-number operation by this predicate.

The symbolic proof covers the entire unsigned 64-bit domain; concrete
boundary and high-word vectors supplement that proof. Earlier dispatch
blocks and every other dispatch block are compared byte-for-byte.
Exact shape and complete bound checks still precede classification.
Unknown numbers still reach ENOSYS before descriptor lookup; known
numbers retain the original EBADF and typed-operation ordering.

## Source verification and refusal controls

Run the deterministic check and source-only suite from a complete checkout:

```sh
python3 -I -S -B tools/author_ext2_regular_fd_stat_owner_stack_v1.py
python3 -I -S -B tests/test_author_ext2_regular_fd_stat_owner_stack_v1.py
```

The generator also supports `--write` for deterministic source/ABI
generation and `--manifest <path>` for a JSON derivation receipt.
Its integration interface is `SOURCE`, `ABI`, `EXPORTS`,
`IMPORTS`, `PINS`, `source_paths()` and `check()`.
The eight declared inputs include this documentation.

The controls prove complete module restoration, complete dispatcher
restoration, unchanged 124-function bytes, exact public signatures, active
versus ancestor ABI identities and counts, all-u64 classification and
unchanged error precedence. Mutations to parent bytes, constants, captured
variables, effects, branch destinations, error codes, getdents, module
inventory and ABI claims are rejected.

The qualification wrapper records all actual project reads and executed
Python source paths, rejects process/native-load attempts and source
writes, and rereads all declared inputs and original parents with their
modes. Absent import-cache attempts are listed separately; they do not
permit extra existing dependencies or filesystem writes.

Earlier regular-owner models and directory-only stack qualification remain
ancestor results. This source candidate requires its own fresh compiled
graph and complete exported-call-chain proof before native qualification.
