# Bounded Linux glob matching, source stage

## Status and exact target

This module prepares a HIA implementation of `glob_match(const char *pat,
const char *str)` from `gregkh/linux` commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The complete original
`lib/glob.c`, public header, KUnit source, and one real consumer source are
retained without edits.

At this initial handoff, the HIA, author, model and source interpreter are
prepared for review. No author check, model run, interpreted HIA call, original
C call, compiler, dynamic-library load, native target or guest has been run for
this module. Any subsequent source result must cite its actual report; these
prepared files do not themselves constitute a passing qualification.

The target is the ordinary `glob_match` API. The same fixed C file also defines
`glob_match_len`; that API is retained as original context and is not provided
by this adapter. In particular, this adapter refuses an unavailable required
byte instead of treating a length boundary as an artificial NUL.

The source snapshot is independent of existing qualification directories and
does not contain a Git checkout. Its audited HIA/parser/interpreter donor
identities come from HeptaKernel commit
`04670543f1cf2ab7b5317030ea6f7d5e587c75d8`. Complete fixed `src`,
`compatibility`, `tools`, `docs` and `tests` path inventories contain no
glob/fnmatch module; the fixed progress and compatibility records likewise
contain no `glob_match` qualification. Indexed code search is supplemental,
not a substitute for those fixed inventories. The attempted full-tree remote
discovery job has a retained historical UNKNOWN and an explicit retirement
fence; its unavailable result is not claimed as evidence of success.

## Public ABI

| Item | Contract |
| --- | --- |
| HIA export | `native_linux_glob_match_v1` |
| Logical arguments | `pattern:readbuf, string:readbuf` |
| Physical words | Pattern address/length, then string address/length |
| Parameter codes | `[6, 6]` |
| Effects | `read, trap`, mask `10` |
| Return | Exact `u64`: 1 for match, 0 for no match |
| Bounded refusal | `18446744073709551360`, the unsigned encoding of `-256` |
| Maximum declared length | `INT64_MAX` for each view |
| Data writes | None |
| Initial memory scope | Two resident, stable, independently owned, disjoint readonly views |

Both length checks run before any data load. A length greater than
`INT64_MAX` returns the distinct refusal value with zero data accesses. Zero
length is representable but does not supply any byte: a call that needs its
first byte refuses. There is no 4096-byte or other arbitrary small length
limit.

Accepted owned views must describe their actual resident extents. The logical
upper-bound refusal fixtures use explicitly labeled raw ABI length metadata;
they do not pretend to allocate an `INT64_MAX\)-byte buffer. Concurrent
mutation, aliasing between the two roots, MMIO, inaccessible accepted extents,
kernel addresses and fault recovery are outside the qualification scope.

Every completed call preserves both complete roots, including bytes after a
NUL and any unused suffix. Refusal also preserves both roots because the
implementation has no store operation.

## Required-byte order

The original matcher reads the current string byte first and the current
pattern byte second. The adapter follows that order. Pattern lookahead,
backslash operands and class bytes are checked only when their original
branch needs them. It does not scan either entire input for a terminator before
matching.

This distinction is visible in ordinary bounded inputs:

| Pattern bytes | String bytes | Result and reason |
| --- | --- | --- |
| `a`, with no further byte | `b`, with no further byte | 0; the first literal mismatch finishes the call |
| `* NUL` | `x`, with no further byte | 1; the trailing star finishes after reading that first string byte |
| `* NUL` | Zero-byte view | Refusal; even a trailing star needs the outer string-byte read |
| `a NUL` | `a`, with no further byte | Refusal; the following string byte is required |
| `[` only | `NUL` | 0; the class cannot match NUL, so no class byte is read |
| `[a` only | `b` only | Refusal; the class scan needs another byte before literal fallback can be established |
| `[a NUL` | `b` only | 0; resident NUL makes the class malformed, then literal `[` mismatches |
| Backslash followed by NUL | `NUL` | 1; the quoted NUL is an end token |

An unavailable required byte yields refusal. A resident NUL can have a
different meaning, including ordinary no-match or malformed-class fallback.
These cases are not interchangeable.

## Pattern language

The implementation preserves the fixed Linux byte semantics:

- `?` matches one nonzero byte. It does not match NUL.
- `*` matches any number of nonzero bytes, including zero bytes. A resident
  NUL immediately after a star is the original early-success case.
- `[...]` matches an unsigned-byte class. A first `]` is a member, so a
  later `]` is required to close that class.
- A leading `!` inside a class complements its members. `^` is an ordinary
  member, not a second negation syntax.
- `a-b` denotes an inclusive unsigned-byte range. A descending range adds no
  members. A final hyphen before the closing bracket is literal.
- Backslash quotes the next pattern byte outside classes. The original code
  also permits quoting NUL; a trailing backslash can therefore match an empty
  remaining string.
- Backslash has no quoting role inside a class.
- A class that reaches a resident NUL without a closing bracket falls back to
  literal opening `[`. Matching then resumes from immediately after the
  original opening bracket, leaving the attempted class suffix to be parsed
  normally.
- Slash, leading dot, newline and bytes 128 through 255 have no special
  pathname treatment. Matching and class ranges use unsigned bytes.

The HIA keeps the most recent star's pattern and string checkpoint. On a
mismatch with a nonzero string byte, it retries that checkpoint one string byte
later. No recursive target call or unbounded target allocation is introduced.

## HIA structure and source checks

The literal HIA template has three functions: the public matcher, a guarded
byte-read helper and a class helper. The class helper checks its own loads,
so the maximum source call depth remains two. The prepared template contains
49 blocks, 135 assignment operations and 49 terminators: 184 executable
statements using this counting convention. Seven static load sites are not a
runtime load count. There are zero stores.

The `operands`, `parameters`, `verify_view_origins` and `parse_structure`
functions are copied byte-for-byte from the pinned in_aton R2 typed author.
Their checks cover complete function signatures, block-local operands,
function-wide unique definitions, branch types/arity, reachability, effect
propagation, nonrecursive calls, block size and fixed view origins. Pattern
and string views retain their distinct origins through every join.

A separate effect pass reads the complete fixed compiler `EFFECT_BITS` and
`OPERATION_EFFECTS` dictionaries as AST literals. It checks each actual
operation and each internal callee's declared mask. The retained compiler
module is neither imported nor executed. Both checked-shift operations require
the trap effect even for a constant zero shift. The current glob template
contains no checked shift, but its source checks include dedicated positive
and negative checked-shift declaration fixtures.

The author accepts only the complete correct template and three exact
single-site incorrect templates. A well-typed edit to a guard, read order or
branch is still rejected when it differs from all complete templates. Separate
negative controls target typed constants, duplicate attributes, undefined
values, swapped view origins and missing operation/call effects.

All source indices are checked below a view length before a load. Public
lengths are at most `INT64_MAX`; post-read and lookahead positions remain
representable without wrapping. Class scans advance to a close, resident NUL
or unavailable required byte. Star retries strictly advance a checkpoint.
These are source arguments, not a measurement of native execution time or
stack usage. The existing native stack policy remains 65,536 bytes and must
be checked by a future actual build.

## Independent model and planned source observations

The model uses a memoized graph of pattern/string positions. A star expands
into zero-byte and one-byte alternatives; it does not copy the HIA
last-star-checkpoint algorithm. Class contents become Python byte sets, with
range membership computed independently. The graph evaluates its first
alternative before the consuming alternative and preserves the bounded
required-byte decisions.

For inputs with two resident NUL terminators, a separately constructed
whole-string byte regular expression also checks the result. It shares the
explicit class-to-byte-set interpretation but uses a different matching
engine. Neither oracle imports or calls original C or HIA.

The prepared finite catalog contains 64 original KUnit literal vectors,
additional exact corner-case literals, every nonzero byte as a quoted literal
and as a question-mark match, a small pattern/string product, and longer
backtracking examples. The KUnit source is retained and every extracted row
binds its exact original span; the original kernel tests are not run.

The current schedule is planned as 723 ordinary model cases, 25 required-read
boundary cases, three raw length-shape cases, four same-root reuse calls and
three incorrect-source calls. These are source schedule counts only; there
are no observed execution counts at this handoff. The 25 boundary cases also
provide independent literal ordered-load expectations. In reuse, two caller
updates repair a short class and later replace the pattern with a trailing
star while keeping the same two enclosing bytearrays.

The interpreter's `module`, `require`, `View` and `Interpreter` components
are unchanged from the pinned donor. The new observation code binds the
complete two-root before/after bytes, every interpreted load and its index,
view extent, source return, model result, incorrect-source distinction and
reuse identity. Its per-case fixture step budget is 1,000,000 operations;
that test-harness budget is not an ABI input-length limit.

The three incorrect templates have distinct prepared witnesses:

| Incorrect template | Pattern / string | Correct / incorrect |
| --- | --- | --- |
| `question-matches-nul` | `? NUL` / two NUL bytes | 0 / 1 |
| `class-caret-negation` | `[!a] NUL` / `b NUL` | 1 / 0 |
| `star-skip-byte` | `*a NUL` / `ba NUL` | 1 / 0 |

These variants have not been compiled or run at this stage.

## Original consumer and source identities

The retained ATA consumer calls `glob_match` on a device model and an optional
firmware revision in `ata_dev_quirks` and
`ata_dev_get_max_sec_quirk_value`. It demonstrates an existing ordinary
kernel-library use for this exact API. No ATA code or device operation is
implemented or executed by this module.

| Fixed original | Bytes | Git blob |
| --- | ---: | --- |
| `lib/glob.c` | 4,636 | `c80d9dd736b4f928cc6a6646a616eb7d4844673e` |
| `include/linux/glob.h` | 330 | `91595e750936e515ba0d829c53b31f89cd2fb943` |
| `lib/tests/glob_kunit.c` | 5,044 | `362b1eda8e5bc49781a20d1dc7d2d65bf2b68248` |
| `drivers/ata/libata-core.c` | 185,473 | `f218773f187fc4fc9b8c04bd3e8a49a720d7881e` |

The source lock contains the full byte counts, SHA-256 and Git identities of
all originals and donors, plus exact original function and consumer regions.
It explicitly records no compiled original translation unit or compiled
region at this stage.

## Source-stage entry points

From the independent repository root, after source review authorizes these
executions:

~~~sh
make -f tools/linux_glob_v1.mk check-source-linux-glob-v1 \
  PYTHON=/usr/bin/python3.14 \
  GLOB_AUTHOR_REPORT=/absolute/fresh/author-report.json

make -f tools/linux_glob_v1.mk source-linux-glob-v1 \
  PYTHON=/usr/bin/python3.14 \
  GLOB_SOURCE_OUTPUT=/absolute/fresh/source-observations
~~~

The author checks complete HIA/ABI/lock bytes and all fixed inputs. The source
interpreter writes complete JSONL observations, caller updates and a terminal
report. Original u64 values remain Python exact integers.

Actual original-C differential execution, compiled ABI/text/stack validation,
protected-page native tests and an execution-blocked saved-native reader are
future qualification stages. They must use their own real receipts and
results. Default runtime and full-Linux acceptance remain HOLD.
