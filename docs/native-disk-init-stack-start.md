# Native initial-stack startup coordinator

The ordinary HIA coordinator in src/disk_init_stack_start.hepta owns the phase,
call counter and result publication around the existing native_disk_exec_stack
provider. The provider source, its argument layout, full page initialization
and refusal rules remain byte-for-byte unchanged.

## Roots and result

| Root | Exact bytes | Role |
| --- | ---: | --- |
| Runtime context | 512 | Existing runtime observations plus the private suffix |
| Startup | 88 | 32-byte ELF metadata, 40-byte stack request, 16-byte receipt |
| Physical stack page | 4096 | The original stack owner's admitted output page |

The three caller-owned roots must be valid, stable and disjoint. None includes
the active boot stack. The borrowed startup request occupies [32,72) and the
mutable receipt occupies [72,88). The static-disjoint HIA compiler verifies
their sibling-view relationship; both loans end before the parent startup root
is read again. The public signature uses the existing six-register-word view
ABI. No compiler profile, prelink capacity or physical page allocation rule is
changed.

All three exact shapes are checked before any content access or write. A
mismatch returns the full-width value -EINVAL (2^64 - 22) and leaves every
root unchanged. With valid shapes, the coordinator performs this sequence:

1. Write phase 9 at runtime byte offset 16.
2. Increment the u64 stack-call counter at offset 96, wrapping modulo 2^64.
3. Invoke the unchanged provider exactly once with the original request,
   physical page and receipt.
4. Zero-extend the provider's u32 result to u64. Any nonzero result returns
   immediately, preserving the provider's effects and the previous observed
   initial stack pointer.
5. On success, copy receipt word 0 into runtime offset 176 and publish phase 10.

The coordinator does not clear the stack page itself, undo provider writes or
reinterpret provider refusal codes. The existing provider initializes all
4,096 page bytes after its own admission, then publishes the initial argument,
auxiliary-vector payload and receipt. General arguments, environment vectors,
process replacement and concurrent ownership remain outside this fixed boot
component.

## Native build and host qualification

Build the independent two-object graph with the existing locked Core,
borrowed-view and static-disjoint compiler artifacts:

~~~sh
python3 -I -S -B tests/disk_init_stack_start_build_support.py \
  --core-compiler build/core-compiler/native-compiler \
  --views-compiler-dir build/link-views-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --output build/disk-init-stack-start-native

python3 -I -S -B tests/test_disk_init_stack_start.py \
  --native-report build/disk-init-stack-start-native/report.json \
  --output build/disk-init-stack-start-host
~~~

Output directories must be new. The builder compiles both objects twice with
an empty PATH, checks the existing provider source hash, admits the complete
two-object/three-ABI-record/one-relocation graph and binds original, relocated
and loaded text. It computes the actual native component call graph with the
existing stack analyzer and preserves the 3 * bound + 4096 policy. The final
runtime image must independently pass its complete stack proof.

The host campaign requires 127 production-coordinator calls:

- 63 coordinator calls in the graph containing the original HIA provider:
  24 successes and 23 value refusals enter that provider; 16 root-shape refusals
  return before the provider call.
- 64 coordinator calls in the graph containing a separately labelled host C
  import observer: 48 status, counter and receipt combinations enter the
  observer; 16 shape refusals leave its observed call counter at zero.

The C observer is external test instrumentation. It records the actual import
arguments and entry-time phase, counter and previous stack-pointer value.
It supplies statuses 0, 1, 2, 3, 0x80000000 and 0xffffffff, and deliberately
writes page markers and arbitrary 64-bit receipt values even on refusal.
Those cases verify forwarding and publication ordering; they receive no
original-provider or guest execution credit.

Every production case compares all 4,696 root bytes and 192 surrounding guard
bytes. The trace retains complete guarded before/after observations and is
replayed without executing native code. Counter fixtures include 0, 1,
UINT64_MAX - 1 and UINT64_MAX; shape refusals include oversized full-width
lengths. Six separately native-compiled coordinator controls alter the
phase, counter, receipt word, result destination or success-status comparison. They must
return and be rejected by the same independent oracle. Control calls are
reported separately from the 127 production calls.

These are qualification requirements, not an assertion that an unexecuted
candidate has passed. Build reports use COMPILED; only an executed host
campaign can report PASS. Neither establishes actual boot, scheduling, SMP,
full Linux behavior or removal of the remaining assembly transport. Whole
Linux acceptance remains HOLD.
