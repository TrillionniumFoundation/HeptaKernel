# Production anonymous configuration runtime composition v1

The versioned builder composes a qualified HIA configuration object with a
fully verified runtime101 build. Its derived bootstrap replaces the static
256-byte anonymous header. Default BOOT selection is a separate installation
gate.

## Actual production caller

The caller has three reversible source edits: the HIA call, a read-only
32-byte request, and the zero-initialized header. The new call follows the
loader-alias retirement success guard and precedes the original anonymous
coordinator.

| View | Bytes | Actual address |
| --- | ---: | --- |
| Mutable system prefix | 65,600 | system_context |
| Read-only phase | 8 | runtime_state + 16 |
| Read-only request | 32 | anon_config_request |

The request contains actual system/PML4/end addresses and version 1. The
existing phase must equal the full 64-bit value 8. HIA validates all shapes,
geometry, and both complete empty ranges before writing only bytes 0 through
255. Actual pointer identity belongs to the caller and final ELF binding;
HIA does not introspect a buffer pointer.

The final binding checks actual ELF64/ELF32 PT_LOAD bytes, three disjoint views,
four stacks, 37 argument bytes, the direct call, and the full 64-bit refusal
guard. It checks the complete initial 122,880-byte context and retains the
original loader-retirement, anonymous-start, and frame transports.

## Complete object and ABI retention

The original verifier authenticates all 101 baseline objects. These remain
the ordered prefix of the 102-object candidate. The configuration object is
reused unchanged from its component qualification; no HIA compilation occurs
in the composition builder.

All object inputs are sealed memfds. The generated linker assigns only the
configuration object's .hia.abi to .hia.anon_config. The original .hia.abi
remains complete, including the dispatcher's strict end-of-section check.
Both final images retain the complete 352-byte new ABI; every old .hia.*
section is compared byte for byte with the verified baseline.

GNU ld may place the new object's text before the original objects when its
file-specific metadata selector opens the input. The binder checks both
possible nonoverlapping interval orders, preserves the relative physical
order of all original text, and checks each complete original text body.

Existing validators receive the complete real final images. The original
native binder checks all old text and relocations, and the new binding checks
the complete configuration text/export/ABI. Bootcall extends its inventory to
102 objects while retaining three contributors, eight records, five external
calls, and 2,656 metadata bytes. Timercall retains its authenticated 99-object
prefix. No mixed 102-object ordinary prelink gate is claimed.

The original pages-lifetime wrapper indirectly requires the loader guard to
lead directly into anonymous initialization. The new wrapper retains its
entire body and explicitly calls the configuration-aware loader binder. A
source inverse restores the original function byte for byte. Its original
pages caller, paging publication, claim receipt, six retained frames, and
no-release checks remain mandatory; the original verifier is unchanged.

## Semantic replay and four stacks

Component evidence contains 246 production calls and seven compiled incorrect
variants. Every component verification invokes the frozen semantic reader in
an independent Python process. It checks complete before/after roots and
return values and must reproduce the saved replay result. Its permanent
execution-denying audit hook stays in the child, allowing the parent to link.

Initial composition saves the exact child command, reader/Python identities,
stdout/stderr, and complete result. A control changed a successful return
0 to 1 while consistently updating declarations, artifact hashes, and report
identities. The reader rejected the return through its semantic check.
Neither replay nor that control executes the native subject.

The unchanged boot, fault, syscall-exit, and callback-completion provers consume
the actual candidate images. The boot proof must include the reachable new
call among 102 bound native regions. It retains the 65,536-byte stack and the
policy of three times the transitive bound plus 4,096 reserve bytes.
Fault and syscall/IRQ capacities remain 16,384 and 262,144 bytes.

A standalone check of the unchanged 10,409-byte configuration text found a
4,776-byte transitive entry bound across six functions. Including the outer
call return address requires 18,448 bytes under the policy. This preliminary
result does not replace any final-image proof.

## Usage

First obtain a complete original runtime101 build with all thirteen compiler
qualifications. Matching compiler executables alone do not replace missing
qualification objects and receipts.

    python3 -I -S -B tools/build_disk_init_anon_config_runtime_v1.py \
      --baseline-report /absolute/runtime101/report.json \
      --config-report /absolute/config-native/report.json \
      --config-replay-report /absolute/config-native-replay.json \
      --output /absolute/new-config-runtime

The output directory must be fresh. Reverify with:

    python3 -I -S -B tools/build_disk_init_anon_config_runtime_v1.py \
      --verify-only /absolute/new-config-runtime/report.json

A BUILT report means composition and final-image proofs passed. The builder
records zero new HIA compilations, native subject calls, and guest executions.
Production guest qualification, default installation, and full Linux
acceptance remain separate gates. Failed attempts retain their own output
directories.
