# Domain bootstrap v2: less live stack, identical ordinary state

The original one-domain coordinator needs 65,248 bytes under the unchanged
64 KiB stack policy, leaving 288 bytes for integration. The additive v2 entry
reduces that requirement to **61,840 bytes**, leaving **3,696 bytes**. It keeps
the complete original owner-v2, paging and VM-state objects and reproduces all
446 retained v1 cases on the same actual input and output buffer addresses.

The v1 source, ABI, author, object, reports and tests remain unchanged. The new
export is `native_default_task_domain_bootstrap_v2`; its successful receipt
remains the exact v1 `DBBOOT01` record. This component constructs ordinary
private context and page-table bytes. Physical placement, pair provenance,
activation and the complete outer boot stack require their own qualification.
Full Linux acceptance remains `HOLD`.

## Contract and ordering

The export has the original six machine-word ABI, returning a full `u64`:

| Root | Capability | Exact bytes |
| --- | --- | ---: |
| Configuration | Read-only | 64 |
| Selected complete domain | Read-only | 16,384 |
| Private destination bundle | Mutable | 163,840 |

The bundle keeps the original complete context `[0,122880)`, paging image
`[122880,147584)`, receipt `[147584,147712)`, padding, 8 KiB copy region and
final 4 KiB guard. The owner still occupies context `[4096,8736)`, and the
complete domain is copied to context `[40960,57344)` after owner admission.
The serialized addresses retain their original checks and interpretation;
ordinary integer fields do not authenticate an actual physical allocation.

Preflight is the exact original helper. It checks every shape, the complete
configuration and whole-bundle extent, selected slot equality, then every one
of the 163,840 destination bytes for zero. The existing refusal precedence is
unchanged: shape/configuration `-22`, slot `-95`, and a nonzero bundle `-16`.
No preflight refusal writes any root or calls a provider.

After admission, the call and publication order remains:

1. Initialize the exact v1 receipt with full-width `-115` uncalled fields.
2. Call the complete original owner initializer and record its full result.
3. On owner success, copy all 16,384 original domain bytes.
4. Call the complete original paging initializer, then paging checker, recording
   each full result before continuing.
5. Call the complete original VM-state initializer, then VM-state checker,
   recording each full result before continuing.
6. Write final zero before publishing receipt phase 6, ready.

Every nonzero provider result is retained and returned as all 64 bits. The
original receipt helper writes the actual provider field, final failure and
phase 7 in the original order. Any private partial effects are retained. A
failed or completed nonzero bundle still refuses a repeat initialization.
The output receipt, phases, lengths, status values and physical-address fields
have no v2-only encoding or extra sidecar.

## The source transformation

`tools/author_default_task_domain_bootstrap_v2.py` pins and reconstructs the
frozen v1 source, ABI and author before generating the additive files. It
retains **13 complete v1 helper bodies byte for byte**, including shape,
configuration, complete zero scan, domain copy, receipt publication, result
handling and all scalar accessors.

Three small helpers group work that completes outside the deepest VM call:

| Helper | Work completed before returning |
| --- | --- |
| `db2_prepare` | Original preflight, receipt, owner initialization and domain copy |
| `db2_paging` | Original paging initialization and check, including result records |
| `db2_finish` | Original VM check, its result record, final zero and ready phase |

The new entry invokes the VM initializer directly. Its loans, constant ranges,
original provider call and reverse `loan.end` sequence are copied from the
complete original `db1_call_3` body with only local variable names changed.
The author verifies the inverse rename. This removes that extra active helper
frame while the complete VM initializer runs. The prepare and paging frames
have already returned at this point.

The old internal entry and the now-inlined internal loan helper are the two
v1 bodies replaced in the additive source. Every original provider source and
whole object remains unchanged. There are still five imports and exactly one
external call site for each provider. No compiler, loan rule, native admission
gate, stack analyzer, multiplier, reserve or budget is weakened.

## Actual native graph and stack result

The qualified graph contains four whole ordinary objects: the new bootstrap,
the retained VM-state object, the retained paging object and the explicit
complete owner-v2 object. The existing native gate admits **17 ABI records and
9 external rel32 calls**. Every complete object text byte, relocation, export
and metadata section is rebound in the actual shared library. The entire
linked text is checked for privileged transitions before host execution.

The qualified disjoint compiler runs twice with an empty `PATH` and produces
identical new subject objects. The ordinary admission gate requires one
additional core compiler invocation. This build therefore has two subject
compiler invocations plus one gate compiler invocation, three in total. The
three provider objects are retained rather than recompiled.

| Measured item | Frozen v1 | Additive v2 |
| --- | ---: | ---: |
| Maximum transitive function bound | 20,376 | 19,240 |
| Required bytes, `3 × (bound + 8) + 4096` | 65,248 | 61,840 |
| Fixed reservation | 65,536 | 65,536 |
| Remaining reservation | 288 | 3,696 |

The reduction is **1,136 actual transitive bytes**, or **3,408 policy bytes**.
All nine complete exports pass the unchanged policy. The new entry reaches
114 functions. This measurement covers the ordinary component graph; a new
outer coordinator and a real boot caller must measure their complete added
frames before any execution is credited.

The frozen native report is
`build/domain-bootstrap-v2-native-637657-r1/report.json`, SHA256
`6f109329824a6493081d34d1baee077f14c4313ee596651d12bb3f8da3e82836`.
The complete new object SHA256 is
`a0e81edf19555b051e460b66b652e2c2b2deb7e24b5ba87556ca3141a6f4477d`.

## Same-address native equivalence

`tests/test_default_task_domain_bootstrap_v2_host.py` reuses the original
independent cases, oracle, seed and saved v1 outputs. It loads both complete
qualified native graphs. For each case, it records all three fully guarded
roots, executes the real v1 entry, and checks its full result and all root
bytes. It then restores that actual pre-v1 guarded snapshot at the **same
addresses**, records the complete restored bytes, executes the real v2 entry,
and checks both results against each other, the independent model and the
retained original output.

The v2 output remains in place for the next case in each continuous lifetime.
Only the original explicit fixture updates are admitted between such cases.
Both libraries' entire loaded text is captured before and after the campaign
and must remain byte-identical to the qualified ELF text. No subject or
provider is mocked or replaced.

| Original case family | Cases |
| --- | ---: |
| Initial and repeat histories | 48 |
| Configuration width and extent checks | 60 |
| Whole-bundle zero checks | 92 |
| Complete domain mutations | 206 |
| Failed-provider continuation histories | 4 |
| Fully backed shape refusals | 18 |
| Preflight refusal precedence | 4 |
| Boundary physical-layout integers | 14 |
| **Total** | **446** |

Each entry runs exactly 446 times, so this new campaign performs **892 actual
ordinary native calls**. There are 31 successes and 415 refusals for each
entry, 410 lifetimes and 36 continued calls. All full backing bytes, including
the original tail canaries and 64-byte guards on both ends of every root,
match. The saved record retains attempts, both native outputs, every full
restore, lifetime retirements, source snapshots and both loaded text images.

The host report is `build/domain-bootstrap-v2-host-637657-r1/report.json`,
128,866 bytes, SHA256
`822aa4d43a7e91e4478eeb59d18a2995a1140e65fac72b0deca52d4dd5936022`.
Its final strict saved verification exits successfully. Internal provider
ordering is qualified from complete source and link binding; the test does
not invent a separately observed internal call trace.

### Independent saved review

The independent review passes with no new compiler, gate, native subject or
guest execution. It rebinds 214 source inputs, all four complete objects,
176,478 object text bytes plus 11 canonical padding bytes, all 17 ABI records,
nine external calls and nine exports. It reconstructs the original provider
models separately and checks all four full observations in each pair: before
v1, after v1, restored before v2, and after v2. Those observations contain
321,719,424 payload bytes and 685,056 guard bytes in total.

Eleven saved-host mutations, four saved-native mutations and seven gate
mutations are all refused. A separate source-level check uses explicit stub
results for 36 paths, plus four preflight error comparisons, to compare exact
write order, full-width first-failure propagation and ready publication. These
source checks are clearly distinguished from the 892 actual native calls;
they do not replace any provider in the native campaign.

The complete independent report is
`build/default-task-domain-bootstrap-v2-independent-review-637657.json`,
97,269 bytes, SHA256
`de576f8f10b4549238123c5a19a4e9d7bbb1d337769822092c500fe6e8c37700`.
Its full work directory, scripts, inherited-helper provenance and stdout/stderr
are retained with the raw delivery. Both frozen native and host report hashes
remain unchanged after review.

## Build and saved replay

The separate Make fragment exposes source, native, host and saved-only gates:

```sh
make -f tools/default_task_domain_bootstrap_v2.mk \
  default-task-domain-bootstrap-v2-all \
  DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_VM_REPORT=build/domain-bootstrap-v1-provider-reference-637657-r1/report.json \
  DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_OWNER_REPORT=build/domain-bootstrap-v1-owner-v2-reference-637657-r1/report.json \
  DEFAULT_TASK_DOMAIN_BOOTSTRAP_V2_V1_HOST_REPORT=build/domain-bootstrap-v1-host-637657-r1/report.json
```

The all target keeps dependent stages ordered under `make -j`. Fresh output
directories are required. To replay the retained final campaign without new
compiler, guest or native subject executions:

```sh
python3 -I -S -B tests/test_default_task_domain_bootstrap_v2_host.py \
  --verify-report build/domain-bootstrap-v2-host-637657-r1/report.json
```

Saved replay binds both whole native graphs, their fixed-stack results, the
original complete v1 campaign, exact input snapshots, every same-address
restore and every output. Physical ownership grants, page accesses, CR3
changes and guest executions remain zero in this ordinary qualification.
The outer pair coordinator and actual runtime integration remain separate
deliverables.
