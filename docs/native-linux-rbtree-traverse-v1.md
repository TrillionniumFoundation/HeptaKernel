# Bounded HIA navigation of resident tree arenas

## Interface and representation

The ordinary HIA module `src/linux_rbtree_traverse_v1.hepta` implements six
navigation operations corresponding to the fixed Linux rbtree code:

| HIA export | Original Linux operation |
| --- | --- |
| `native_linux_rb_first_v1` | `rb_first` |
| `native_linux_rb_last_v1` | `rb_last` |
| `native_linux_rb_next_v1` | `rb_next` |
| `native_linux_rb_prev_v1` | `rb_prev` |
| `native_linux_rb_first_postorder_v1` | `rb_first_postorder` |
| `native_linux_rb_next_postorder_v1` | `rb_next_postorder` |

Every export accepts `arena:readbuf, base:u64, count:u64, node:u64`.
The view expands to address and length, giving five native register words.
The implementation has twelve functions, read/trap effects, no stores and
no external imports.

The arena uses little-endian, 24-byte records. IDs 1 through `count`
identify records; ID 0 denotes null. Byte offset 0 stores
`(parent_id << 2) | low_two_flag_bits`, offset 8 stores the right-child ID,
and offset 16 stores the left-child ID. The representation is a versioned
bounded-ID interface. It does not adopt Linux's raw-pointer ABI.

The result is a node ID or null. An invalid shape, followed out-of-range ID,
or exhausted traversal budget returns `HIA_BAD_SHAPE = 2^64 - 256`.
All six exports accept a null starting ID and return zero after shape
admission without accessing data. For `next` and `prev`, this is an
explicit extension of the original C non-null precondition. Those cases
are excluded from the original-C comparison.

### Admission and finite access

Before any data access the module checks:

- The declared view length is at most `2^63 - 1`.
- `base <= view.length`.
- `count <= floor((2^63 - 1) / 24)`.
- `24 * count <= view.length - base`.
- A nonzero starting ID is at most `count`.

Every node used for a subsequent field load is checked before that load.
For a selected node ID `i`, field offset `f` in {0, 8, 16}, and byte
index `j` in {0, ..., 7}, the accessed offset is

`base + 24 * (i - 1) + f + j <= base + 24 * count - 1 < view.length`.

The admitted count also bounds these arithmetic expressions below
`2^63`. Eight byte loads assemble each word, so arbitrary byte alignment
is supported. Each descent or parent climb has a budget of `count` node
visits. A selected-edge cycle therefore terminates with the shape sentinel.

These checks inspect the chosen path. The contract requires a stable,
resident arena and valid tree topology for general equivalence to Linux.
It does not establish global ordering, balancing, reciprocal links or
validity of unvisited fields. Navigation itself does not require the
red-black balance properties; structurally valid unbalanced chains are
included in the tests. Concurrent writes and unmapping are outside the
stable-view contract.

### EMPTY_NODE and postorder

The empty-node marker is the exact word `node_id << 2`, with both low
flag bits zero. `next` and `prev` test this marker before examining
children. First/last and postorder operations follow the original,
different rules. In particular, an isolated self-parent node with null
children returns itself from `next_postorder`. Dedicated literal
fixtures preserve that behavior and the early empty-node return even when
unvisited child fields contain stale IDs.

## Two independent comparisons

The fixed reference is
[gregkh/linux at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
The complete `lib/rbtree.c`, `rbtree.h`, `rbtree_augmented.h` and
`rbtree_types.h` are compiled unchanged. The official documentation and
`lib/rbtree_test.c` are retained for source review; the upstream test
program is not reported as executed.

Five separately identified host headers provide compiler, container,
stddef, RCU-name and export declarations. Their RCU definitions are serial
host compilation shims. No RCU or concurrency semantics are qualified.
The host wrapper uses static assertions for the original 24-byte node
layout and offsets, and actually invokes the six selected original
functions.

The HIA input contains IDs. Each C observation instead receives an aligned
arena of actual pointers. The harness constructs that arena, records its
complete physical bytes before and after the call, and converts every
parent/color/child field back to IDs. Both canonical images must equal
the original fixture. It also compares the actual C result with the HIA
result. Arbitrary alignment is tested for the HIA packed representation;
the C pointer arena keeps the alignment required by its original type.

The independent Python model builds entire inorder and postorder ID lists
using an explicit DFS worklist. It selects the expected result from those
lists instead of reproducing the HIA parent-climbing or successor loops.
Fifteen fixed literal model/control checks cover a known three-node tree
and the three distinguishable incorrect implementations.

## Completed native campaign

| Observation | Actual calls |
| --- | ---: |
| Correct HIA on ordinary buffers | 17,291 |
| Correct HIA in a readonly protection-page subprocess | 114 |
| Separately compiled incorrect HIA variants | 3 |
| Original Linux C, across ordinary/protected/control observations | 12,311 |

The correct HIA total is 17,405; including incorrect controls, 17,408 HIA
navigation invocations were observed. The original C count comprises
12,238 ordinary, 70 protected-worker and three control calls. HIA-only
shape refusals, malformed graphs and extended null next/prev inputs are
not counted as original Linux calls.

The finite schedule includes all ordered binary-tree shapes through six
nodes with two ID permutations, every root alignment crossed with every
arena byte offset, balanced and one-sided trees through 8,192 nodes,
subtree roots, all selected-node positions in the small trees, standalone
empty markers, full-width invalid IDs, selected cycles and arithmetic
shape refusals. The complete ordered catalog is
`tests/linux_rbtree_traverse_v1_cases.py`.

Ordinary records retain the entire HIA allocation, including prefix,
padding and suffix guards, and each corresponding original C pointer
allocation. The protected subprocess uses `PROT_READ` accessible pages
with HIA payloads ending immediately before `PROT_NONE`. Its 42
inaccessible-pointer cases check null returns and pre-access refusal.
The other 72 calls use resident readonly payloads. The C observations
inside that subprocess use separate ordinary aligned pointer allocations
and full before/after guard checks; they are not reported as protected C
mappings.

Loaded complete text is recorded and checked against the ELF for the
correct HIA image, all incorrect images and both C process loads.

### Actual incorrect implementations

| Variant | Deliberate defect | Distinguishing observation |
| --- | --- | --- |
| `first-direction` | First descends right | Returns ID 3 instead of ID 2 in the literal three-node tree |
| `ignore-empty` | Next omits the empty-node check | Returns ID 2 instead of null from the standalone empty-node fixture |
| `post-right-first` | Postorder descends right first | Returns ID 3 instead of ID 2 in the literal three-node tree |

Each variant is authored, compiled twice, admitted through the original
capacity-24 prelink gate, linked, inspected, checked by the unchanged stack
policy, loaded and actually called. The raw results and full input/guard
observations are retained.

## Compilation and stack

The original first compilation failed before any subject invocation. The
generator had repeated block-parameter names in two pairs of sibling
blocks. The repaired generator assigns unique names to every non-entry
block parameter. Removing its new block prefixes exactly reconstructs
the failed source; arithmetic and control flow were preserved.

The historical author's added block-name check contained an overescaped
regular expression. It matched none of the 59 block declarations in the
correct source, so that check did not cover block parameters. Its dense
SSA check still ran. This defect in the author's self-check does not
change the HIA bytes that were compiled and observed in the recorded
native campaign. The historical author and original reports remain
frozen in the evidence archive.

The corrected public author calls `validate_definition_names(text)`
from `generate()`. It parses every function and block header, requires
nonempty block coverage, checks function-local block-parameter and SSA
definition uniqueness, and rejects non-dense or noncanonical SSA names.
The function signature and its entry block intentionally share parameter
names and are not double-counted. Unparsed or malformed declarations are
refused. This is a structure and definition-name check, not a replacement
for the compiler's control-flow, type, memory or ABI checks.

The separate pure Python regression entry is
`tests/test_linux_rbtree_traverse_v1_author_selfcheck_v2.py`. It compares
all four HIA variants and their canonically serialized ABIs byte for byte
against the frozen author, checks the 12-function inventories and block
counts 59/59/59/61, exercises duplicate parameters and parameter/SSA
collisions, and injects the historical broken regex to ensure empty
coverage is refused. It executes no compiler, native subject, target
library, guest or saved-native replay.

```sh
python3 -I -S -B tests/test_linux_rbtree_traverse_v1_author_selfcheck_v2.py \
  --baseline-author /frozen/tools/author_linux_rbtree_traverse_v1.py \
  --candidate-author tools/author_linux_rbtree_traverse_v1.py \
  --report /new/output/author-selfcheck-v2.json
```

The baseline author must have SHA256
`1f13a30ccea9bfa36241bc7fe2a22bb9d364eee02d5abebbc0dab36dc21d40dd`.
Its matching frozen source and ABI must also be present in that baseline
checkout. The existing public Make author `--check` entry automatically
uses the corrected validator after this patch is published.

The failed author, source, ABI, build report and compiler streams remain
under the recorded failure/preimage paths. The successful original
`build-r2` stays frozen. Historical saved-native replay requires its
original complete source and toolchain-input closure, including the
archived pre-fix author. The separate author self-check does not claim a
new current-checkout native qualification or a new old-path saved replay.

All six correct exports have a conservative reconstructed body bound of
8,904 bytes. Including the entry return address gives 8,912 bytes, with
the unchanged policy:

`3 * 8912 + 4096 = 30832 <= 65536`.

This is a standalone exported-path bound. A future composed caller needs
its own full stack check. This module introduces no runtime adoption,
guest execution, physical-memory action, tree mutation, balance repair,
cached/linked extension or augmentation callback qualification. Full
Linux acceptance remains `HOLD`.

## Public acquisition and saved verification

Use a fresh destination for every output/report:

```sh
make -f tools/linux_rbtree_traverse_v1.mk check-native-linux-rbtree-traverse-v1 \
  PYTHON=/usr/bin/python3.14 \
  RBTREE_TRAVERSE_AUTHOR_REPORT=/new/output/author.json

make -f tools/linux_rbtree_traverse_v1.mk native-linux-rbtree-traverse-v1 \
  PYTHON=/usr/bin/python3.14 \
  HIA_CORE_COMPILER=/qualified/core/native-compiler-rebuilt-2 \
  HIA_DISJOINT_COMPILER_DIR=/qualified/disjoint \
  RBTREE_TRAVERSE_BUILD_REPORT=/existing/build-r2/report.json \
  RBTREE_TRAVERSE_OUTPUT=/new/output/native

make -f tools/linux_rbtree_traverse_v1.mk verify-native-linux-rbtree-traverse-v1 \
  PYTHON=/usr/bin/python3.14 \
  RBTREE_TRAVERSE_SAVED_REPORT=/existing/native/report.json \
  RBTREE_TRAVERSE_REPLAY_OUTPUT=/new/output/replay
```

The public saved-verification target completed with all 17,291 ordinary
and 114 protected observations, all original C fields and results, three
incorrect controls, four reconstructed static build proofs, twenty
malformed-record refusals and four execution-blocking probes.

Only the pinned GNU objdump may run during replay, with exact fixed
arguments, saved ELF text bytes, and one matching `posix_spawn` per
decoder launch. Native target loads, calls and other subprocesses are
blocked. This is an execution guard for the trusted replay program, not
a hostile-code sandbox. Replay performs zero new subject calls, C calls,
compilations or target-library loads.

The source batch and the complete retained evidence bundle are separate
publications. The original source SHA256 is
`9c286356c78b6702dc1010106b1e08d269761811b347eb14053ec829e9f8de72`.
The successful original ABI SHA256 is
`cfbf63dda055c340cc97fbd91c535c2172b1795eb604b3264d83d958bc31cf96`.
