# Experimental current102 provenance verifier v2

## Status

This is a separate source-derived checker prototype. Complete source binding and 32 short source, byte-fixture, corruption, and invocation-isolation tests pass. No complete current102 image verification has run through it. Existing current101/102/103 sources, reports, default entries, and acceptance gates remain unchanged.

The preceding 6ffd cohort's exact commands, complete output, identities, and post-test source readback are in [the source validation directory](../validation/current102-provenance-v2-source-20261222/). Those historical results are not relabelled as tests of the exec-fetch refresh. Their duration measures short tests under the recorded workload, not image-verifier speed.

The independent 27-node fixture observes 378 node verifier entries in the original recursive binding call. The new public phase executes 27 complete node bodies; its private binding phase invokes no provenance body. Component, inventory, bootcall, and timercall helper work remains. No real-image time or peak-RSS improvement is claimed.

## Files and public boundary

| Path | Responsibility |
| --- | --- |
| `tools/author_current102_provenance_v2.py` | Lock 33 original sources; prove the full inverse and each continuation split. |
| `tests/current102_provenance_v2_sources/` | Twenty-eight complete derived source artifacts. Their historical build/CLI functions are not entry points. |
| `compatibility/current102-provenance-v2-source-contract.json` | Exact identities, edits, movement obligations, assertion/call inventory, and continuation plans. |
| `tests/current102_provenance_v2_runtime.py` | Fresh private loading, capability checks, ordered execution, reader observation, and experimental public entry. |
| `tests/current102_provenance_v2_spool.py` | Private byte snapshots and the finite, non-executable value graph. |
| `tests/test_current102_provenance_v2.py` | Source, refusal, byte-fixture, and isolation controls. |

There is no Makefile or workflow integration. `verify_image` creates its own source
graph, read epoch, and invocation. It does not accept a previous PASS or an
injected verifier. A completed call would return its own `CHECKED_NOT_PROMOTED`
document with strict-original differential qualification and runtime integration
both false. It explicitly says the unchanged public original101 verifier was
not invoked.

The original outer binding's historical fields remain only in its comparison
projection. They permit full comparison with the saved report; they do not
become a new historical report or a claim that its unchanged public verifier ran.

## Full source derivation

The pinned source cohort is published at `17708b0b761c011e14e29fe0118a0cc1d7fc402c`.
Thirty-two complete source pins retain their `6ffd63cc13385fa92c747b0a668727c687c38755`
bytes. Only `tests/disk_init_exec_fetch_build_support.py` follows its
published exact-report reader migration in the new cohort.
Complete original lengths and SHA-256 values must match before transformation.
Each native layer contributes `verify_build` and `linked_binding`; the outer
current102 owner contributes `read_inputs`, `linked_binding`, and `verify`.
These 57 selected functions acquire a required keyword-only `_v2` capability.

Only the declared call retargets, capability parameters, and generated header
change. The inverse recovers each entire original file byte for byte. Original
helpers and unselected source remain unchanged. The contract records the
complete original assertion and call inventory.

The 33 direct pins govern reversible derivation, not every transitive repository
dependency. The experimental entry also captures the actual source bytes of its
fresh import graph and includes them in final readback. The previous 6ffd short-test
capture, in `r7-6ffd/`, records all 238 loaded repository modules, the derived units,
all direct pins, the test/capture code, and the Python executable before and
after 32 prototype tests and 10 published receipt controls (274 source files).

A separate change to `tests/disk_init_exec_start_build_support.py` on main is
outside these 33 direct pins but is an actual imported component. Its original
source-input and component gates still apply; these tests cannot certify an old
native report against changed helper bytes.

The preceding prototype cohort followed published commit
`6ffd63cc13385fa92c747b0a668727c687c38755`. Its two six-del source pins and the
exec-prepare predecessor-reader pin were updated explicitly, followed by full
regeneration and inverse checks. The 238-module import graph comes from a fresh
published-source base, including the changed indirect exec-start helper. The
original source files were not changed by the prototype.

The old 3db and intermediate 81ce cohorts remain in `cohort-3db32/`,
`cohort-81ce/`, and their original run directories. Their test results are not
relabelled as tests of this new cohort. The 6ffd exec-prepare node now runs its
complete original path/length/hash/same-buffer/schema/78-object reader in both
phases; no reader check was replaced by a cached predecessor.

The exec-fetch cohort refresh changes one of the 33 direct pins from
`16636 / 3c27979dd2076ea82cc51a0a512ed2349d0cc0755761336153333aedce5a0a11`
to `17506 / a93896c3dca9af3e85737841482fc80671b4d8402f4b1255686cb8406f5c7e0f`.
The new helper is copied unchanged from its published author commit
`17708b0b761c011e14e29fe0118a0cc1d7fc402c`. The author regenerates the
exec-fetch source unit and the contract with the same derivation rules; the
other 27 source units remain byte-identical. All 68 pre-existing assertions
in the 11 original exec-fetch functions retain their AST and order. Its new
`read_preserved_runtime` adds eight assertions and authenticates the complete
77-object predecessor report before parsing that same byte buffer. The old
inline report layout is intentionally refused by that published migration;
the preserved assertion inventory does not assert layout equivalence.

This adds the 24th external predecessor reader. The 32 existing prototype
test methods are retained, with exact cohort counts and the complete reader
fixture extended to 24 owners. The 12 published exec-fetch receipt tests and
10 existing exec-prepare receipt tests remain unchanged. These are source
and byte-fixture controls; this refresh supplies no native compilation,
provider execution, guest boot, or full-image differential qualification.

| Original obligation | New boundary | Preserved requirement |
| --- | --- | --- |
| Outer `current.verify_build(original)` | Fresh `qualify` walk | All 27 complete bodies run in prefix/child/suffix order. |
| Native `base.verify_build(original)` | Single direct child barrier | Exact owner, evaluated positional arguments, and keyword order. |
| Binder's own `verify_build(built)` | `require_qualified` | Same live invocation, complete node bytes, and completed provenance. |
| Native `base.linked_binding(...)` | Child binding barrier | Actual completed child result feeds the original assignment; every suffix statement follows. |
| `read_preserved_runtime(built)` | `predecessor` | Complete unchanged original reader runs, including its receipt and JSON checks. |
| Outer `current.linked_binding(...)` | `bind_top` | All native binding bodies apply to both actual image paths, with complete ordered inventories. |
| Candidate, metadata, observer, physical, and stack proofs | Original outer calls | No success placeholder or missing-check flag replaces them. |
| Original source/tool rereads | Original statements plus final epoch pass | Every captured original byte is reread and compared with its same-invocation snapshot. |

The 24 external predecessor readers execute in both original prefixes: once
during qualification and once during binding. They are not replaced by a
parsed-report cache. Binding compares the complete returned child value with
this invocation's qualified capture. The remaining three nodes use their existing
embedded predecessor data or are the terminal memory node.

The following columns count literal `assert` statements in selected bodies,
including nested statements. They are not total checks: helpers and `require`
retain additional obligations. The contract contains the complete call lists.

| Original module in `tests/` | Verify assertions | Bind assertions | External reader in both phases |
| --- | ---: | ---: | --- |
| `disk_init_callback_dispatch_runtime_build_support.py` | 27 | 14 | Yes |
| `disk_init_loader_alias_start_runtime_build_support.py` | 28 | 13 | Yes |
| `disk_init_timer_activate_runtime_build_support.py` | 31 | 14 | Yes |
| `disk_init_syscall_start_runtime_build_support.py` | 25 | 10 | Yes |
| `disk_init_import_prepare_runtime_build_support.py` | 25 | 8 | Yes |
| `disk_init_device_prepare_runtime_build_support.py` | 25 | 8 | Yes |
| `disk_init_descriptor_start_runtime_build_support.py` | 30 | 9 | Yes |
| `disk_init_paging_activate_runtime_build_support.py` | 27 | 8 | Yes |
| `disk_init_activation_start_runtime_build_support.py` | 27 | 8 | Yes |
| `disk_init_stop_start_runtime_build_support.py` | 25 | 9 | Yes |
| `disk_init_callback_finish_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_callback_observe_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_exit_publish_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_fault_publish_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_paging_start_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_anon_start_runtime_build_support.py` | 24 | 5 | Yes |
| `disk_init_pages_start_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_context_start_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_stack_start_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_exec_start_runtime_build_support.py` | 18 | 3 | Yes |
| `disk_init_memory_admit_runtime_build_support.py` | 18 | 2 | Yes |
| `disk_init_memory_start_runtime_build_support.py` | 18 | 2 | Yes |
| `disk_init_exec_prepare_runtime_build_support.py` | 18 | 2 | Yes |
| `disk_init_exec_fetch_build_support.py` | 18 | 2 | Yes |
| `disk_init_usercopy_runtime_build_support.py` | 31 | 6 | No |
| `disk_init_vm_runtime_build_support.py` | 29 | 7 | No |
| `disk_init_memory_build_support.py` | 18 | 25 | No |

The terminal memory node executes its complete verifier and binder bodies.
Baseline, memory, activation, timer, loader retirement, PMM, user memory, boot,
frame, stack, and page owners still run. Repetition inside that subtree is not
claimed removed.

## Ordered execution and memory lifetime

A split is allowed only at one direct child statement. Prefix, original child
statement, and suffix must reconstruct the entire function body in order.
Unsupported control flow rejects. The executor saves the prefix's live values,
descends, restores one environment, and executes its suffix. Child expressions
are evaluated once at the original boundary.

All original keyword arguments are preserved, including bootcall inputs from
import preparation through device, descriptor, paging, activation, and stop.
Stop's original decision not to forward that keyword further is retained.
The state inventory includes arguments and assignment targets, excluding
comprehension-local targets. A test executes the real usercopy prefix and checks
that its generator variable `name` is not captured as a parent local.

Registries retain snapshot locators and completion bits, rather than decoded
predecessor reports. No suspended Python frame or recursive parent execution
frame keeps those reports alive. The original top report, outer raw report
bytes, current environment, actual child binding result, and loaded source text
can still be live. JSON encoding/decoding can temporarily hold several
representations of the current snapshot. This is a source-level lifetime
argument, not a measured peak-RSS result.

`inventory_extension`, `bootcall_inputs`, `timercall_inputs`, and related helpers
remain unchanged. They can reread receipts and retain their own shorter chains.
Not all validation work is described as linear, and not all duplicate reads are
claimed eliminated.

## Private snapshot format

The finite JSON value graph has dictionary, list, tuple, and concrete POSIX-path
tags. Scalars are null, Boolean, integer, finite float, and string. It preserves
dictionary insertion order, container aliases, list/tuple distinctions, and path
values/aliases. Cycles, duplicate keys, unsupported types, unknown tags, invalid
references, orphan nodes, and non-finite numbers reject. No pickle, callable
decoder, imported class reconstruction, or executable deserialization is used.

Each store creates a fresh private directory and nonce. Its files are exclusively
created, read-only regular files with full length, hash, explicit source/owner/
role origin, and same-invocation registry identity. Another store's row or a
copied row rejects. Complete readback and origin checks precede resuming a
parent; a missing or corrupted snapshot fails verification.

## Actual input reads and invocation isolation

The observer sees actual CPython `Path.read_bytes` return values. It does not
replace readers or supply cached bytes. Strict text returns are additionally
bound to full input bytes with the original newline interpretation. A private
binder cannot introduce a pathname input absent from this invocation's
qualification.

The final pass reads each captured original and its private snapshot completely
in bounded chunks, comparing every byte, both lengths, and both hashes. This
covers observed receipts, sources, objects, tools, and both image inputs. It is
not a stat/timestamp cache. A `/proc/self/fd` alias must be fully sealed and match
an already captured original's complete bytes. The final pass rereads the
original path, not the closed transient descriptor.

Unreviewed pathname opens, integer file-descriptor opens, threads reaching the
audit hook outside its observing thread, lossy text decoding, writes outside
the fresh derived-output directory, disabled observation, and caught observer
failures reject. A pre-opened descriptor previously escaped observation; the
original gap and exact pre-fix runtime are retained in `r4-fd-gap/`. The new
integer-descriptor refusal poisons the epoch, even when its exception is caught.

This mechanism covers reviewed complete Path readers and audited open calls.
It is not global I/O interception: arbitrary `os.read`, `mmap`, and reads on a
file object opened before the epoch are not observed by these hooks. Those
mechanisms cannot be counted as qualified original inputs through this observer.
The result explicitly declares `global_io_interception` false. Integer opens
inside standard-library subprocess code are also refused until a specific
supported boundary is qualified. Actual original-reader/subprocess coverage
remains a concrete prerequisite of the full differential campaign; unsupported
paths must never be bypassed.

Every public call loads fresh private repository-module namespaces. Temporary
private module names are removed afterward. Historical module names/functions
are not replaced. Invocation/store state is cleared on exit, and the next call
reads and qualifies its own inputs again.

## Completed controls

The 32 test methods cover full source inverse, all 52 continuation plans,
required capabilities, altered original/derived sources and contracts, fresh
private loading, 27 real initial verifier refusals, 27 real unqualified binder
refusals, and the real usercopy comprehension prefix.

The full 27-node byte fixture compares original order, keyword forwarding, and
binding result. A second fixture executes 24 original external readers in each
phase and finally rereads all 53 original fixture inputs. Further controls
exercise parent suffix failure, changed qualified data, corrupt snapshots,
ownership/expiry, a fresh call after prior success, actual reader returns, text
newlines, final external mutation, observer failure, and sealed aliases.

Fixture images are small byte files. They are not ELF images, compiled HIA,
kernel execution, or substitutes for guest tests.

~~~sh
python3 -I -S -B tools/author_current102_provenance_v2.py --check
python3 -I -S -B tests/current102_provenance_v2_runtime.py --source-check
python3 -I -S -B tests/test_current102_provenance_v2.py
~~~

The author's `--diff` prints the reversible source edits. `--write` regenerates
only the new source units and their new contract.

## Remaining strict differential qualification

Before any real integration, the following work remains:

1. Run the unchanged strict original public verifier and this new checker on the
   same complete immutable current102 provenance tree and both actual final
   ELFs. Preserve the original source-root and receipt paths. Compare the entire
   binding projection and all obligations, rather than selected counters.
2. Exercise every actual reader and subprocess path. An unsupported reader must
   remain a concrete refusal, never an unobserved read or successful placeholder.
3. Compare rejection behavior for changed receipts, source/tool/object bytes,
   relocations/providers, ABI metadata, observer bytes, physical layout, and
   stack/control bindings. Preserve both executions' complete evidence.
4. Check final readback across actual qualification/binding mutation boundaries,
   including both ELFs, without removing any complete source/object read.
5. Measure real elapsed time, peak RSS, snapshot disk usage, and input-read work,
   including remaining helper recursion and snapshot I/O. The small fixtures do
   not establish these measurements.
6. Make later integration a separate explicit change. Do not change old reports,
   pins, counters, entry points, or acceptance gates through this prototype.

## Historical reset and failure limits

Earlier review observed a current102 image stage reaching `LINKED` after
2,091.59 seconds. Its later builder verification ended with signal 9 at
3,050.7 seconds overall, with a configured 5,400-second timeout. The cause was
not established; these observations do not justify a timeout or out-of-memory
diagnosis.

The container reset then lost those old current102 image and failure files.
Those timings are historical observations, not newly replayable image evidence.
Original native101 provenance was separately restored and verified in the
runtime recovery work.

The root runtime coordinator has also reported a subsequent after-reset image
attempt, r1, ending with signal 9. This prototype does not convert either failed
attempt into a qualified image or infer the signal's cause. Its new short-test
evidence and any later actual image evidence must remain distinct.


The additional 10 published exec-prepare receipt tests exercise actual files.
Their outer-projection controls use explicit mocks to reach expected subsequent
refusals; they are not full predecessor or linked-image qualification.

The earlier static lifetime review's 22-reader / roughly 9.13-GB logical parsing
total belongs to the old 3db/frozen101 cohort. The 6ffd report layout has changed
and adds a 23rd external reader. No new total bytes, peak RSS, or elapsed native
time is inferred by scaling those historical numbers.

Execution-order counters describe the managed 27-node chain. Calls inside
unchanged component/inventory/bootcall/timercall helpers are neither counted
as eliminated nor suppressed; complete real-graph work remains unmeasured.
