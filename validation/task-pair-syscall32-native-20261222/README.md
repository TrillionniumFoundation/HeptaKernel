# Native task-pair syscall32 qualification — 2026-12-22

This campaign qualifies the additive `task_pair_syscall32_authority.hepta`
ordinary HIA object on the x86-64 host. It corrects syscall-number dispatch for
the bounded two-task authority while keeping the original pair source, original
raw-wait and terminal provider objects, and default runtime unchanged.

The pinned Linux x86-64 entry saves the complete original RAX but passes a
sign-extended low 32-bit syscall number to dispatch. The new HIA variant decodes
the low 32 bits for its seven supported positive syscall numbers. It separately
normalizes the terminal publisher's kind to `60` or `231`, while retaining the
full captured RAX in the departing child's saved frame. The x32 indicator stays
present in bit 30; the variant has no x32 dispatch table.

## Observed results

| Check | Observed result |
| --- | --- |
| Deterministic HIA and ABI derivation | PASS; only `tp_dispatch` and `tp_child_exit` change |
| Ordinary native graph | Three complete objects, twelve ABI records, four external relocations, eight exports |
| Provider preservation | Both original complete provider objects and all five original provider exports preserved |
| Original pair regression probe | Three original HIA entries; ordinary `39` returns PID 1, `0x0000000100000027` returns `-38` |
| Variant host campaign | 205 scenarios; 710 attempted, completed, raw-observed and verified native entries |
| Entry breakdown | 205 initializations, 120 PIT captures, 385 syscall dispatches |
| Stateful history | 685 reuses of actual native allocations; 1,325 allocations retained and checked disjoint |
| Independent saved replay | PASS for all 710 entries; zero additional native entries or guest boots |
| Native stack policy | 58,672 required bytes of the fixed 65,536-byte reservation; original 3× multiplier and 4,096-byte reserve retained |
| Guest executions in this campaign | Zero |
| Full Linux acceptance | HOLD |

The original pair probe demonstrates the behavioral difference on an actual
fresh native compilation. Its three entries are separate from the variant's 710
entries. The expected PID result comes from the pinned Linux entry semantics and
the fixture's protected PID configuration; this campaign makes no claim of
executing a reference Linux syscall.

The host scenarios comprise 30 identity cases, 120 unsupported-number cases, 15
retained-scope cases, and 40 normal lifecycle histories. They exercise zero high
bits and four distinct nonzero high-word patterns, both task slots, both normal
termination numbers, early and blocked wait ordering, and the existing bounded
wait selectors. Unsupported negative low-32-bit numbers and x32-tagged numbers
remain unsupported.

The host runner carries the actual authority and parent-page allocations from
one native call into the next. It compares each incoming allocation with the
expected prior state, retains every root for the complete campaign, records
whole before/after buffers and prefix/suffix canaries, and checks loaded export
addresses and the complete sealed library text before and after every call.
Expected state is calculated by the separate byte model. The test does not
reconstruct native history by replacing it with model-generated buffers.

## Identities and evidence

The source base is `881e3e674a6487c928e99d591e719815149976ba`. The Linux primary
reference is commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`; the three complete
entry sources are retained under
`tests/linux_reference/task_pair_syscall32_locked/`. The generator checks their
byte lengths, SHA-256 values and Git blob identities before deriving the variant.

| Artifact | SHA-256 |
| --- | --- |
| New HIA source | `265dd0f2b83a9e42c93fa2c03a9a72a22c36726118401d71bf8e4c647f2ccbee` |
| New authority ABI | `560e465e78db1e0e1c9feccec555c9eb6b8121bc6cf9fc3bf422863410f37e78` |
| New caller object | `0f86392da8b55f5d35c792c65fb0f0b7c01dec0faf1934bd14e3c539f63a4200` |
| Preserved raw-wait object | `f557704e5670b4948b1383f26308d6e42bf80cb60e1c2918e82f83b0d7e68450` |
| Preserved terminal object | `dbbb8256df53978a8441a05b6fbc0699e6124ec41ec6467de9023ae6961c6ffb` |
| Evidence archive | `86e5f1f36e88e297a6d1773676c6870a17b8a925590b3f2ae4bfd4f9104d003b` |

[execution-summary.json](execution-summary.json) retains actual counts, command
lines, timings, source identities and the unchanged-original comparison.
[archive-receipt.json](archive-receipt.json) records the complete archive
readback. [evidence.tar.xz](evidence.tar.xz) is 1,071,144 bytes and contains 5,378
payload files plus its member manifest. Its 19,859,757 payload bytes include:

- Both fresh native compilations, objects, graph admission, stack proof and
  exact source snapshots.
- All 710 variant native-call records and their whole before/after buffers,
  complete host report, source snapshots, stdout and stderr.
- The separate three-entry original-pair probe, its executable operator script,
  call records and whole before/after buffers.
- The successful saved-replay output and execution receipt.
- The evidence packer itself and the complete per-member size, mode and hash
  manifest.

Every archived payload was reopened and compared with its retained original by
mode, size, SHA-256 and complete bytes. Packaging added no subject entries and no
guest boots. Absolute producer/source paths are deliberately retained in raw
reports; replaying these historical reports requires those exact paths to be
restored. Fresh reproduction should use a new output directory.

The last host progress checkpoint is the raw-observed checkpoint written before
the final semantic assertion, so it records 710 completed/raw calls and 709
verified calls. It is preserved exactly. The final report and the subsequent
independent replay establish all 710 verified calls.

## Reproduction

With the existing qualified core and disjoint compiler distributions available:

```sh
make -f tools/task_pair_syscall32.mk check-task-pair-syscall32-source
make -f tools/task_pair_syscall32.mk task-pair-syscall32-all \
  CORE_COMPILER=/path/to/core/native-compiler \
  DISJOINT_COMPILER_DIR=/path/to/disjoint-compiler \
  TASK_PAIR_SYSCALL32_ROOT=/path/to/new/output
```

The explicit Make file keeps the versioned feature separate from the default
kernel selection. Its saved-verification target verifies both the original
native admission proofs and every retained host observation without invoking a
subject export. The source-only GitHub workflow exercises deterministic
derivation and the 205-scenario plan; remote CI execution is not claimed by this
local campaign.

## Scope

This is ordinary native host qualification. It does not establish hardware task
transfer, actual child termination, a default-runtime `wait4` implementation,
fork, slot reuse, SMP, general usercopy or physical resource reclamation. All
runtime, default-wait4 and full-Linux acceptance flags remain false or HOLD.
The new PC/Q35 guest integration is a separate campaign and must retain its own
whole-image binding, stack proof and observed hardware evidence.
