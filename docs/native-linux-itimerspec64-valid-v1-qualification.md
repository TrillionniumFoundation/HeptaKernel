# Native Linux itimerspec64 validity qualification

The first actual native campaign and saved replay passed. See the [observed result and evidence index](../validation/native-linux-itimerspec64-valid-v1-20261231/native-r2/RESULTS.md). The frozen campaign retains the original document bytes; this link was added after execution.

This document defines the additive native campaign for
`native_linux_itimerspec64_valid_v1`. Its HIA implementation, ABI, exact
original-C translation unit, source lock and source fixtures were published
separately. Native driver source, synthetic contracts and planned call counts
are not execution evidence. A qualification requires the actual build,
acquisition and separately audited saved replay reports described here.

The component is the ordinary Linux aggregate `itimerspec64_valid` predicate.
It does not acquire a clock, arm a timer, copy user memory, dispatch a syscall
or change scheduling or the default kernel runtime. Full Linux acceptance and
runtime integration remain HOLD.

## Original source and interface

The upstream is `gregkh/linux` at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, identified by its preserved source
as Linux 7.3.4. Six whole files contain 22,362 bytes. Nine exact active regions
contain 799 bytes and preserve the actual types, structures, normal
`timespec64_valid` helper and aggregate `itimerspec64_valid` function.
The isolated translation unit is 3,572 bytes, SHA256
`f9d586dc79c36406f2079803ffd208c9352bb2873d9637afe9be0602a3f3cf80`.
Its sole bridge forwards a const pointer and returns the genuine C bool.

The authoritative contracts are:

- [ABI](../compatibility/native-linux-itimerspec64-valid-v1-abi.json).
- [Original source lock](../compatibility/native-linux-itimerspec64-valid-v1-linux-source-lock.json).
- [Exact original-C translation unit](../tests/linux_itimerspec64_valid_v1_reference.c).
- [Pure source checker](../tests/linux_itimerspec64_valid_v1_reference.py).
- [Component source description](native-linux-itimerspec64-valid-v1.md).

The selected GNU Linux x86_64 LP64 little-endian layout has a 32-byte
`struct itimerspec64`, alignment 8, and four complete eight-byte fields:
interval seconds at 0, interval nanoseconds at 8, value seconds at 16, and
value nanoseconds at 24. This layout has no internal struct padding.
Each seconds field must be nonnegative. Each nanoseconds field must satisfy
the original unsigned-long comparison against one billion, which also rejects
negative raw values. Normal validity accepts zero fields and maximum signed64
seconds with valid nanoseconds; it does not use strict or set-time-of-day
seconds limits.

The HIA entry accepts an exact 32-byte resident readonly capture. Every other
full unsigned64 length returns encoded EINVAL
`18446744073709551594` before a helper call or byte read. Admitted content
returns complete unsigned64 0 or 1.

| Side | Actual language/FFI arguments | Actual result |
|---|---|---|
| HIA | readonly view pointer, full unsigned64 capture length | complete unsigned64 |
| Original C | one 8-byte-aligned `const struct itimerspec64 *` | genuine `bool` |

HIA logical parameter code 6 expands to two physical words. Its effect mask is
10, with no import or mutable output. The C binding is
`ctypes.c_void_p -> ctypes.c_bool`, with no invented extra length or scalar.
Saved C `True` and `False` must not be replaced by integers 1 and 0. The HIA
result is never masked to a byte, bool or low32 value. The incorrect
`true-returns-wide` module must preserve its actual full result 4,294,967,297.

The source short-circuit order is interval seconds, interval nanoseconds,
value seconds, value nanoseconds. Native observations verify results and
complete byte invariance, not instruction-level read order or speculative
access.

## Additive native files and frozen inputs

The entry point is
[tests/test_linux_itimerspec64_valid_v1_native.py](../tests/test_linux_itimerspec64_valid_v1_native.py).
It uses the new
[readonly adapter](../tests/linux_itimerspec64_valid_v1_native_adapter.py)
and [original-C builder](../tests/linux_itimerspec64_valid_v1_native_reference.py).
The two new synthetic contract suites cover these source contracts. They do
not rerun the published component source/model/VM tests.

The source closure includes the C builder's complete `source_paths()`,
published author/ABI/HIA/LICENSE, catalog, both new contract files, component
documents, unchanged toolchain and stack policies, and recursively imported
local helpers. It explicitly includes
`src/linux_time64_predicates_v1.hepta` and
`tests/test_author_linux_time64_values_v1.py`: the former supplies the complete
name-only adapted byte reader; the latter supplies the generic source VM/parser
referenced by the published source tests. Binding them does not run the old
author, suite, VM or native campaign.

There is no new bootstrap workflow. The separately prepared public Make
fragment is only an explicit caller of the same modes. It does not change
the native source closure, root Makefile or default runtime.

## Explicit stages

The caller supplies already qualified tools and a fresh external output
directory for every stage. The driver does not download tools or rerun their
qualification. Runtime and C-tool identities belong to the host that actually
executes the campaign; identities from another host are not substituted.

```text
python -I -S -B tests/test_linux_itimerspec64_valid_v1_native.py --plan

python -I -S -B tests/test_linux_itimerspec64_valid_v1_native.py \
  --build --core-compiler /qualified/core-compiler \
  --disjoint-compiler-dir /qualified/disjoint \
  --output /evidence/itimerspec64-build-r1

python -I -S -B tests/test_linux_itimerspec64_valid_v1_native.py \
  --run /evidence/itimerspec64-build-r1/report.json \
  --output /evidence/itimerspec64-native-r1

python -I -S -B tests/test_linux_itimerspec64_valid_v1_native.py \
  --replay /evidence/itimerspec64-native-r1/report.json \
  --output /evidence/itimerspec64-replay-r1
```

These are invocation examples, not completed execution. `--plan` derives the
case/model inventory without compiling, loading target libraries, allocating target
buffers or calling targets. Internal `--protected` is launched by acquisition
with exact build and C-reference report paths.

### HIA build

The correct source and twelve returning incorrect modules are compiled
independently through the original core/Disjoint path. Every module retains
its actual source and complete artifacts. The build preserves the original
six-word public ABI gate, exports, complete function bodies, stack policy and
prelink validation.

The planned budget is 13 modules, 39 compiler invocations, 13 prelink gates and
13 exported stack proofs. A subprocess audit records every actual compiler
attempt in order, including variant and exact argv. Attempted process counts
and completed-module counts remain distinct. The build loads no target
library and calls no target.

Only published HIA and ABI bytes are checked here. The driver does not rerun
the source author, source VM, 13 component tests or 16 provenance tests.

### Original C and acquisition

The first `--run` calls the new C builder once. That one call performs two
fresh compilations of the exact original TU and seven compiler-driver
processes total. It retains both outputs, dependency files, complete separate
stdout/stderr, tool identities, PIDs, exit statuses and bounded cleanup
receipts. Both library byte streams must be identical. The original
dependency and ELF gates remain unchanged.

All original hardening flags are retained, including explicit
`-Wl,-z,separate-code` and `-Wl,--rosegment`. These choose the reviewed GNU
linker profile while preserving the nonempty-load-segment ELF gate. They do
not modify the original TU or six whole source files. The builder itself
does not load or call a target.

Ordinary acquisition loads thirteen HIA modules and one original-C library.
A separate bounded protected child loads only the correct HIA module and
the same original-C library. Complete acquisition therefore requires fourteen
HIA loads and two original-C loads, each bound to an actual `ctypes.dlopen`
audit event and a successful sealed-library receipt.

Each actual call checks the complete sealed file and loaded text before and
afterward. Attempt events retain actual arguments, entry and ctypes signature;
return events retain the original returned value and type. The observed
return is not filled in from the model.

## Complete readonly-owner transport

Every resident row has one physical logical owner and one captured view.
HIA and C use separate actual allocations. The verifier checks that complete
allocation spans do not overlap; protected spans include both inaccessible
guard pages. The captured view offset is added to the actual logical-root
address. No field is split into a replacement owner.

HIA keeps the fixture's byte alignment, including unaligned views. C uses a
whole-owner projection with seven real bytes filled with `0xC7`. A prefix
between zero and seven bytes makes the actual struct pointer divisible by
eight. All fixture prefixes, fields, tails and caller updates retain their
relative positions. Projection bytes are independently observed and checked.
No C pointer arguments are formed for a skipped call.

Ordinary allocations have a complete observed `0x91` prefix and `0xB1`
suffix. They are not physically readonly: their `readonly_mapping` field is
false. The source API is readonly and every byte must remain unchanged.

Protected allocations use the existing guard-page transport with
`readonly=True`. The entire accessible span, actual addresses, page alignment,
logical owner, projection bytes, readonly flag and both guard spans are
checked. For admitted protected inputs, the actual 32-byte struct end meets
the next inaccessible page on both sides. Refused short or oversized captures
still retain each side's actual owner observations, but C is not called.

Raw NULL rows run only in the protected child. They have no allocated owner
and no C observation. All their full unsigned64 lengths differ from 32,
including sign-bit and maximum-word metadata. Exact-length NULL is outside
the valid captured-view contract and is never called. A metadata refusal
does not establish nullable-pointer or runtime ownership validation.

## Retained histories

The catalog has twelve retained steps, eleven transitions and ten explicit
caller byte assignments. The logical owner is 48 bytes: seven prefix bytes,
a 32-byte view and nine tail bytes. One step temporarily changes the view
length to 31 and is refused; the following step restores length 32. Its
actual address and both complete owners remain stable.

Every side starts from its own actual allocation. Before a new step, its
explicit `caller_updates` are applied to its own previous observed bytes.
C state is not reset from HIA or expected-model bytes. The saved verifier
reconstructs the C before-state from its own previous after-state and the
explicit `data_hex` assignments. It separately checks HIA continuity,
allocation generation, both sealed libraries, geometry, alignment and
untouched projection/guard bytes.

The predicate never writes an owner and needs no result-carry protocol.
A skipped C observation keeps its actual owner and `None` argv/value,
without a fabricated return. The harness retains address identity; the
source predicate itself does not retain a borrow or pointer.

## Ordered corpus and negative controls

The frozen source catalog specifies these planned counts:

| Group | Planned HIA calls | Planned original-C calls |
|---|---:|---:|
| Ordinary correct rows | 7,584 | 7,540 |
| Retained rows | 12 | 11 |
| Incorrect returning modules | 12 | 11 |
| Protected resident rows | 48 | 4 |
| Raw NULL metadata rows | 48 | 0 |
| Total | 7,704 | 7,566 |

The driver's first `--plan` independently derives the inventory. These remain
plans until complete actual journals prove every attempt and return.
A complete campaign would have 30,540 FFI events: one attempt and one return
per called side. C skips emit no FFI events.

The corpus includes full four-field interactions, byte patterns, signed64
endpoints, nanosecond boundaries, independent high32 contents, unaligned
views, owner tails, exact-shape refusals and retained caller changes. An
admitted content-invalid row still calls the actual C predicate and records
its false result.

The twelve compiled incorrect implementations cover each ignored field,
an inclusive nanosecond bound, low32 nanosecond truncation, strict/settod
seconds limits, wrong true/false returns, the wide return and accepting
an oversized capture. Every witness is safe and returning; original helper
functions and CFG blocks remain present. The oversized witness is HIA-only:
the correct C admission remains false although the incorrect HIA returns.

Each saved part also defines 66 corruption checks from actual recorded rows:
56 saved-record modifications and ten FFI-event modifications. These cover
bool-versus-integer and full-width values, signatures, entries, arguments and
arity, pointers, lengths, all four fields, complete owners, C projection,
mapping flags, loaded text, allocation spans, C skips and retained history.
The ordinary part includes the two special wrong-return/shape witnesses;
the protected part includes both guard spans and raw-NULL cases. These
offline checks do not make new target calls.

Counts distinguish actual C true/false values, HIA zero/one values, HIA
wide values, the specific incorrect wide-return witness, unaligned HIA
pointers, C projection prefixes, actual readonly mappings and actual guard
ends. A wide HIA return count includes encoded EINVAL; the separate
incorrect-wide counter identifies the 4,294,967,297 control.

## Audited saved replay and retained evidence

Separate `--replay` reads all frozen source snapshots, compiled modules,
stack proofs, C build receipts, complete owner observations, exact FFI events
and protected-process receipts. It verifies both parts and all saved
corruptions. The execution audit rejects target/library loads, new compilers
and unapproved subprocesses. It permits only the original trusted static
decoder on the exact retained HIA artifacts.

Successful replay requires 39 allowed static decoder invocations: thirteen
complete modules checked at top level and the same thirteen during each
part verification. This is not 39 exported functions or new native execution.
Replay target calls, C calls, compilers, library loads and guests remain
zero; an unintended rejected operation is still a replay failure.

Every stage creates a fresh output directory. Failures retain their actual
reports and raw streams; a later profile cannot overwrite or relabel them.
Complete source snapshots bind paths, bytes, SHA256 and modes. Runtime and
tool receipts identify the actual executing host.

Publication should retain complete inventories, original-C outputs,
compressed observation journals, uncompressed events, protected child
captures, independent readback and every original failed attempt. A terminal
summary alone is insufficient. A passing native campaign establishes this
ordinary readonly predicate and its ABI boundary. Hardware time, timer
installation, user-pointer validation, access-order equivalence, SMP,
scheduler policy and default runtime integration remain separate.
