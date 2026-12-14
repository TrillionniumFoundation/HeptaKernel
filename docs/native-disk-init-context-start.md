# Native initial user-context coordination

The ordinary HIA export native_disk_init_context_start owns the invocation
counter and result publication around the unchanged
native_disk_init_user_context constructor. It accepts an 80-byte read-only
request and one 1,280-byte mutable late aggregate, then returns a u64 result.
The source uses the existing disjoint profile; it adds no privileged operation.

## Exact contract

Both root lengths are checked before reading, writing, or calling the provider.
A mismatch returns -22 represented as u64 and leaves both roots unchanged.

For accepted root lengths, the coordinator increments the u64 count at late
offset 1,264 using wrapping addition. It then borrows the startup record at
late [464,552) as read-only and the context at late [0,192) as mutable, and
calls the original constructor exactly once. The request is passed unchanged.
The previous status at late offset 1,272 remains visible throughout the
provider call. After both loans end, the provider's u32 result is zero-extended
to u64, stored at offset 1,272, and returned without remapping.

The coordinator performs no outer clearing or rollback. A provider's context
writes survive even when it returns a nonzero status. The unchanged original
constructor preserves its context on refusal; the controlled host import also
tests the more general caller contract with deliberate context writes on every
status, including 0x80000000 and 0xffffffff.

| Late interval | Role and caller permission |
| --- | --- |
| [0,192) | Context; mutable only through the provider loan |
| [192,200) | Captured frame; retained |
| [200,208) | Existing padding; retained |
| [208,464) | Fault record; retained |
| [464,552) | First 88 startup bytes; read-only provider loan |
| [552,616) | Remaining startup state; retained |
| [616,624) | Existing padding; retained |
| [624,1112) | ELF page work; retained |
| [1112,1264) | Existing receipts and state; retained |
| [1264,1272) | Invocation count; incremented before the provider |
| [1272,1280) | Result; published after the provider returns |

These intervals describe the existing aggregate. The runtime binder separately
requires exact final ELF symbol positions, write permissions, the read-only
request extent, and exclusion of all four active stack reservations. Ordinary
host pointers do not establish guest physical ownership.

## Component admission and host campaign

The component builder compiles the caller twice with the qualified native
disjoint compiler and the complete unchanged constructor twice with the
qualified native views compiler. It admits the two-object graph through the
existing 24-object gate, checks all three ABI records and the one imported
rel32 call, binds the complete loaded native text, and measures the transitive
component stack. The full image still requires its separate stack proof.

The host suite composes the existing independent interval and architectural
frame oracle in tests/test_disk_init_user_context.py with the caller's counter
and publication contract. It freezes that oracle with all other repository
inputs. The production campaign requires 341 coordinator invocations:

| Graph | Coordinator calls | Provider evidence | Shape refusals |
| --- | ---: | --- | ---: |
| Original HIA constructor | 274 | 263 admitted provider calls | 11 |
| Controlled C observer | 67 | 56 observed imports | 11 |

The original provider is uninstrumented: its admitted-call count is derived
from accepted root shapes. The controlled import count is measured by the C
observer and verified in the retained trace. Per-case expected provider-call
counts are separate from those observations.

The original graph covers valid frames at both ends of the user entry page,
high-arena allocations above 0x3ff000, literal last-fit allocations at the
0x5df000 arena ceiling, end-crossing refusals, invalid request and startup
words, every dirty context byte, and request/startup/context refusal ordering.
Every production call compares both complete roots and all four 32-byte guards.

The C observer checks exact request, startup, and context pointers and lengths.
During each reached import it records the incremented counter and old result,
then writes distinctive context words even on refusal. Its status/count/old
result matrix includes zero, low refusals, high-bit u32 results, counts zero
and one, and both sides of u64 wrapping. The observer is host instrumentation;
its observed calls are reported separately from admitted original-provider
calls and receive no guest execution credit.

Eight additional controls change the count, count location, result location,
result width, returned value, result timing, startup offset, or context extent.
Each changed caller must compile twice and execute against the observer.
The suite requires an observable disagreement with the independent contract.
A compiler refusal is a failed control, not a detected runtime defect. These
eight calls remain separate from the 341 production invocations.

The suite retains complete guarded before/after bytes in a compressed trace,
rereads that trace independently, and verifies source, tool, native object,
shared library, and loaded text identities after execution. The compilation
outputs, observer source/object, mutant sources/objects/libraries, attempt
journal, seed, and reports remain in the output directory.

Run the component builder and host suite using qualified compiler artifacts:

~~~sh
python3 tests/disk_init_context_start_build_support.py \
  --core-compiler path/to/core-compiler \
  --views-compiler-dir path/to/views-qualification \
  --disjoint-compiler-dir path/to/disjoint-qualification \
  --output build/disk-init-context-start-component
python3 tests/test_disk_init_context_start.py \
  --native-report build/disk-init-context-start-component/report.json \
  --output build/disk-init-context-start-component-host
~~~

The counts above are required assertions in the campaign. This document does
not assert that a pending candidate has passed them. Component and host
reports keep runtime qualification false, guest executions zero, and full
Linux acceptance HOLD. Whole-image binding, retained predecessor campaigns,
the unchanged boot-stack policy, and actual guest execution provide their
own evidence.
