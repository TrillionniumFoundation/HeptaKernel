# TLS-call producer qualification

## Status and scope

The isolated profile is hepta.hia.program.tlscall.v1. Its compiler profile is
hepta.hia.tlscall-compiler.v1 and its records use .hia.tcabi, HIATLC01 and
contract 9. The profile declaration and exact import observer are in
[the profile](../compatibility/hia-tlscall-profile.json) and
[the structural observer](../tools/tlscall_contract.py).

This document describes an authored qualification campaign. Until its fresh
CI receipt reports PASS, compiler reproduction and normal host transport are
pending. The initial source checkpoint has executed no new compiler, host
subject or guest. A proposed candidate lock is evidence for review; it does
not satisfy the released-only validate_compiler API.

Even a successful producer receipt does not qualify the TLS owner, actual
FS/GS operations, usercopy, syscall 158, a mixed privileged native linker gate
or the default runtime. Full Linux acceptance remains HOLD.

## Native producer chain

The original kernel producer remains locked to the Hepta checkout
565ee9bb13c06e6aaf748611747617379b76c4c2. Ordinary authoring and the unchanged
disjoint compiler use f33d8da316de8fdf27b504371f1a5310997ff548. Those two
checkouts have different roles and must not be substituted for one another.

The original kernel compiler compiles the compiler-only bridge. That bridge
rebuilds itself once; both executables must be byte identical. The bridge
then compiles the complete TLS-call compiler, followed by three native
successor rebuilds. All four complete executables must be identical. Every
native producer invocation uses an empty PATH and retains its original output,
errors and input source. Python authors HIA source; it does not emit the new
machine code.

The isolated compiler retains the existing 192-function and 2,048-block
compiler budgets and the 11,000-instruction full compiler limit. The bridge
remains within 10,000 instructions. The old payload instruction limit remains
8,192. Original disjoint, bridge and complete compiler private-layout records
must match exactly. Twenty-four existing lock files are preserved by explicit
content identity. Their names are frozen in the new bootstrap; the proposed
new lock lives separately at compatibility/hia-tlscall/toolchain-lock.json.

The campaign compiles a fixed compatibility corpus under the original
disjoint producer and the new producer and compares entire object bytes.
That corpus includes five existing kernel component sources, the ordinary
copy provider, sibling-view providers, all six-register scalar/read-view
shapes, nested views, dynamic helper views and a control-flow edge after
loan ends. It also reproduces the complete old disjoint compiler with the
new compiler and requires the exact original executable bytes.

Original disjoint refusal sources are compiled under both producers.
The required result is return code 2 with empty object output. TLS-specific
refusals cover exact terminal names, declared parameter/result/effect
mismatches, missing transitive privilege/atomic effects, unlisted atomic
imports, old headers and inherited invalid loan constructions. These are
compiler inputs only. No refused object or invalid borrowed range is executed.

## Exact terminal transport without hardware operations

The normal probe has one 1,024-byte mutable root plus two u64 scalar arguments.
It requires the exact root extent before borrowing any range.

| Range | Use |
| --- | --- |
| 0–31 | SET expected read view |
| 32–159 | SET receipt mutable view |
| 160–191 | Snapshot mutable view |
| 192–255 | Copy request read view |
| 256–447 | Copy plan read view |
| 448–703 | Copy workspace mutable view |
| 704–735 | Ordinary copy source |
| 736–767 | Ordinary copy destination |
| 768–799 | Four complete u64 results |
| 800–1023 | Unchanged ordinary backing |

Each sibling group ends all loans before the next group. The actual ordinary
copy provider copies the 32 source bytes to its disjoint destination.
Every other byte is compared against an independent expected root.

The three privileged-named imports bind to explicit arithmetic-only HIA test
doubles. Their bodies use scalar arithmetic only: they do not access memory,
read privileged registers, issue syscalls or call real providers. Their
flattened scalar signatures observe every pointer/length register, SET's
zero-extended u32 option, and its full u64 desired value. The full-width result
sets bits 63 and 32 and is saved as eight bytes in the root. This makes
truncation visible in both the native return and retained root bytes.

The original kernel producer emits each arithmetic body as f0. GNU objcopy
changes that public name to the exact terminal name. The observer requires
the complete executable and allocated bytes, symbol semantics and all
non-string/non-symbol sections to remain unchanged. It allows only removal
of an original empty, nonallocated relocation section. The full original
and renamed objects are retained.

The probe, ordinary copy provider and three arithmetic bodies are linked
from sealed memfds. All original object paths are reread. The observer binds
every caller metadata field, all four external call relocations, each entire
provider text, the original ordinary ABI section and the complete caller
text with only its declared call displacements changed. Contract 9 remains
distinct from ordinary contract 1; no ordinary native gate is broadened.

Before host loading, the unchanged canonical stack analyzer measures the
complete bound call graph. The standalone requirement is
3 * (export stack bytes + 8) + 4096 <= 65536. This is a component bound, not a
proof of any runtime's four stacks. The complete decoded native text must
contain no privileged or system-transition instruction. The loaded text of
all five objects is compared in full before and after all normal calls.

The complete planned host matrix is six option words by seven desired values,
with two calls reusing each of 42 ordinary allocations. It contains 84 native
caller entries, 252 arithmetic-double calls and 84 ordinary-copy calls.
The latter two counts are attributed to the fully bound, sequential caller
control flow; there are no separate provider-entry counters. All 86,016 root
bytes and 10,752 ordinary canary bytes are compared across the matrix.
No invalid address, protected page, deliberate fault or modified code image
is used. These calls provide transport evidence only.

## Retention, freezing and released use

The dedicated workflow first parses every new Python source and prepares
the HIA inputs without compilation or subject execution. It reconstructs
the original producers, then executes the complete bridge/full compiler
chain, compatibility comparisons, source refusals and normal transport.

The CI recorder reopens every reported file, all retained phase inventories,
the producer's static source closure and every materialized tracked input in
both upstream checkouts. Each retained source is bound to its Git blob, byte
count, SHA256 and mode. The project HEAD must equal GITHUB_SHA and all three
source checkouts must remain clean.

The receipt prints the exact candidate-lock text and its identity, so a
reviewer can freeze the observed bytes without inventing a compiler digest.
Once that lock is committed, the same workflow automatically uses released
mode and requires exact lock reproduction. The runtime-facing API accepts
only that released PASS and rereads its original source, producer, executable
and qualification evidence.

The recorder starts no compiler, native subject or guest. It keeps original
kernel-bootstrap observations separate from the 84 new ordinary calls.
All phase directories and original failures are retained by Actions.

Commands are encoded in
[the dedicated workflow](../.github/workflows/native-hia-tlscall.yml).
The implementation is
[the native bootstrap](../tools/bootstrap_hia_tlscall.py),
[the normal transport observer](../tests/test_hia_tlscall_transport.py) and
[the CI receipt recorder](../tools/record_hia_tlscall_ci.py).
