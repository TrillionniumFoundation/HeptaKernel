# Ordinary shared-v2 configuration qualification

The actual native campaign completed on 2027-01-01 using the published,
unchanged Core and Disjoint compiler profiles. All six graphs compiled:
the correct two-object configuration graph and five separately compiled
incorrect controls. The 24 subject-object compiler invocations produced
identical pairs. Complete object text, ABI, relocation, executable-segment
and transitive stack checks passed. The correct graph requires 22,672 bytes;
the largest control requires 22,768 bytes under the existing 65,536-byte
ordinary-call capacity.

The campaign returned from all 251 native calls: 246 correct calls and five
incorrect controls, with every incorrect implementation detected. The durable
journals contain 251 attempts, 251 known returns and 251 complete observations,
with no unknown outcome or unfinished observation. Before-and-after static
bindings and a separate saved-data replay passed. The replay launches only
the recorded static decoder; it loads no subject library and adds no subject,
compiler or guest calls. The [complete original evidence](../validation/native-disk-init-shared-config-v2-20270101/README.md)
retains the build, all journals, compressed observations, compiler closures,
source snapshots and archive readback.

## Earlier source and harness checks

The revised Python harness passed syntax parsing and 21 isolated failure-boundary
probes using exact AST-extracted helpers and explicit Python callbacks. Those
checks loaded no HIA subject library, invoked no HIA compiler, and made no HIA
subject, guest or physical-backend call. They did not import the complete native
module or qualify its real two-object graph.

The unchanged eight-input source-model report remains separate actual evidence:
all 80 cases passed, and the guarded author reproduced the exact published HIA
and ABI bytes. Those earlier checks add no native calls to the new campaign.
Default-runtime integration and full Linux acceptance remain open.

## Subject and bindings

The correct graph contains the byte-identical original
`src/disk_init_anon_config_v1.hepta` and the versioned
`src/disk_init_shared_config_v2.hepta` adapter. Its two exports are
`native_disk_init_anon_config` and `native_disk_init_shared_config_v2`.
The adapter imports the original provider once. The native gate must admit
exactly two objects, three ABI records and one external call relocation.

The builder uses the retained Core lock and validated Disjoint profile. It
compiles each subject object twice with an empty PATH, preserves both object
stdout streams, checks exact ABI records, and binds each complete original
object text section into the linked executable load segment. The sole rel32
call must resolve to the original provider in that same graph. The linked ABI
bytes must equal the ordered original object ABI bytes. Stack analysis covers
both exports and the linked helper calls under the retained stack policy and
a 65,536-byte ordinary-call capacity.

The correct graph and five separate incorrect-source graphs require 24 subject
object compiler invocations. This count excludes compilation or execution used
by existing link-gate tooling. Incorrect graphs change the final magic, shared
book offset, original-failure predicate, full-width private status, or original
tail-zero decision. The last control changes a private control copy of the
provider; the correct provider and its published source remain unchanged.
The original-failure control changes the comparison to compare.eq(zero,zero),
retaining the original branch and both basic blocks. It therefore avoids the
unreachable-block defect in the earlier branch-to-jump control.

## Running

Use a fresh output directory and a complete repository source root. Substitute
the actual absolute paths of the already-qualified compiler artifacts:

```sh
python3.13 -I -S -B tests/disk_init_shared_config_v2_build_support.py \
  --core-compiler /absolute/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/disjoint \
  --output /tmp/shared-config-v2-native-r1/build
python3.13 -I -S -B tests/test_disk_init_shared_config_v2_native.py \
  --build-report /tmp/shared-config-v2-native-r1/build/report.json \
  --output /tmp/shared-config-v2-native-r1/host
```

Both scripts refuse optimized Python. The build report initially records
failure and becomes COMPILED only after all object, source, compiler, gate,
text and stack checks pass. The host report starts RUNNING. A separate observer
parent supervises the campaign worker; that parent never loads a subject
library. It changes the result to PASS only after the worker exits successfully,
all immutable-input checks pass and durable journal counts reconcile. The
default whole-campaign deadline is 600 seconds and can be set with
`--campaign-timeout` (1 through 3600 seconds). A failed or signaled worker
produces FAIL without asserting a total native-call count.

## Native observations

The completed host campaign made 246 calls to the correct graph and five
calls to compiler-built incorrect graphs:

| Section | Correct native calls | Evidence |
| --- | ---: | --- |
| Literal cases | 160 | All 80 independent byte-contract cases against each export |
| Wide declared lengths | 18 | Three noncanonical full-width lengths for each root and export |
| Retained allocations | 12 | Five real allocation sequences, including direct provider then adapter |
| Protected child probes | 56 | Both exports, 36 all-NULL malformed-shape calls and 20 guarded calls |

Every returned call saves all three roots before and after the call, full-width
return values, declared lengths, root hashes and the independent expected
state hashes. Refusals must preserve every root byte. Success may alter only
the independently specified configuration header. Source literals exercise
both fresh-zero intervals and nonzero data outside them. Ordinary allocations
are deliberately unaligned and have canaries on both sides.

Retained calls use the actual preceding native output in the same allocations.
An already initialized v1 header cannot be upgraded by calling the v2 adapter:
the original freshness check refuses it. A fresh v2 call first invokes the
real original provider in the linked graph. Repeated calls by either export
must refuse without changes.

Four explicitly recorded test-driver edits cover accepted-load-range slots
at 1168, the byte-ceiling slot at 1200 and a nonzero policy-allocation marker
at 1280. Data or policy written before configuration must trigger the
unchanged original freshness refusal. These edits are fixtures: neither the
loader nor the policy-bootstrap function is called by this two-object
campaign. Every edit has its own before/after record, so retained-state
transitions cannot silently skip a test-driver mutation.

Guarded children place each real root against the start or end guard page.
Phase and request roots are read-only. Refusal cases also make the entire
state allocation read-only. All-NULL probes use invalid declared shapes and
must return before any payload access. Before each target call and each
post-return observation phase, the harness sets the default SIGALRM action,
unblocks it and arms a 15-second deadline. Each incorrect graph has one
complete, safely allocated witness; an intentionally wrong writer never
receives a malformed tiny allocation.

## Durable failure evidence

Each call has a sequence of fsynced plain JSONL records under `journals/`:

| Record | Meaning |
| --- | --- |
| attempted | Complete before-state and call arguments are recorded before the call; this is intent, not proof that machine entry occurred |
| returned_u64 | The full-width return value is recorded immediately after return and before any canary or payload observation |
| root_observed | Each readable payload and both canary regions are recorded independently; a Python observation exception is recorded as unreadable |
| observation_complete | All roots were read and canaries remain intact; semantic agreement is recorded separately |
| observation_failed | A canary or readability check failed; the known return and all available root observations remain saved |

Records have a sequence number and a chain of hashes. Every append writes the
full line, fsyncs the file and closes its descriptor. File creation also fsyncs
the containing directory. Failure accounting uses these plain records and
does not require a valid gzip footer.

Each protected child has its own journal. The child closes the inherited
parent gzip descriptors before doing its work and exits with `os._exit`, so
it neither writes nor finalizes a parent's compressed stream. The parent
retains each child journal and records exit status, signal or timeout.
A signal does not erase the attempted or returned records that preceded it.
The outer supervisor similarly preserves evidence when an ordinary call
kills the campaign worker. The worker and every protected child remain in the outer stage's inherited
process group. Each controlled fork sets Linux PR_SET_PDEATHSIG to SIGKILL,
reads that setting back and checks the captured parent PID before subject work.
This closes the parent-already-dead setup race and preserves parent-only KILL
cleanup as well as outer process-group cancellation. The setting must be armed
separately after each fork, as documented by the
[Linux parent-death signal manual](https://man7.org/linux/man-pages/man2/PR_SET_PDEATHSIG.2const.html).

The observer handles TERM/INT while it owns the worker, masks those signals
across fork and reaping, and kills only its still-unreaped owned worker PID for
internal cleanup. It establishes a waitable SIGCHLD disposition before forking
and restores the previous disposition afterward. Static decoder/profile checks
run in the observer before and after the subject worker, so that worker creates
only controlled, parent-death-protected children. It never creates a new session
or process group.

Saved-data reconciliation recomputes expected states, validates readable
payload and canary observations, checks the journal hash chain, and verifies
retained buffer transitions including the four explicit test-driver edits.
It distinguishes durable attempts, known returns, completed observations,
failed observations, attempts with unknown outcomes and returns whose
observation never finished. A damaged or partial final line is reported
rather than silently discarded as a complete log.

PASS requires 251 distinct attempt records, 251 known returns and 251 complete
observations with the exact per-section counts above. Correct graphs must
match the independent byte oracle; each of the five incorrect graphs must
differ while its observation remains complete. FAIL reports retain the
known lower bounds and unresolved outcomes. They do not turn an unknown
attempt into zero native calls.

Complete calls also have compressed JSONL traces containing all three roots,
the return value and hashes. Protected children retain individual compressed
records when observation reaches that point. These are additional artifacts;
plain journals remain the failure evidence when a worker dies before gzip
completion. Static source, compiler, object and library bindings are checked
before and after a successful host campaign.

## Executed harness-only checks

The retained probe program tests exact helper definitions extracted from the
native-host source. Metadata hashing and callback functions are explicit test
scaffolding. Subject-library loading, the full native module import path and
compiler/linker execution are outside this result.

The 21 checks cover normal evidence; callback exceptions; damaged canaries;
changed refusal roots; post-return observation exceptions; partial journal
lines; incomplete gzip; successful and failed protected-child journals;
worker KILL and ALRM; a signal after a known return; a real 0.3-second worker
deadline; parent TERM and KILL; outer-group TERM and KILL; a real 1.5-second
deadline with a child; parent death before arming; and inherited SIGCHLD=IGN.

For each of the five cancellation-tree cases, three pidfds confirmed that the
observer, worker and leaf had exited. The test controller acted as a subreaper
and collected adopted fixtures. An already-dead parent caused the setup-race
probe to exit 125 before its post-guard marker. Fault and deadline journals
retained their unknown attempts or known-return/incomplete-observation states.

The probe process ran with a 128-MiB address-space limit, a 20-second CPU limit
and a 45-second outer wall limit. Test fixtures had their own independent
parent-death and alarm cleanup. This result is evidence about the harness
failure boundaries, not native configuration behavior.

The tested native-host source is SHA256
`c6f873d4342358f147e01472e4d42af02a618ff4cc44163bd9d3a79c48c23e6c`
(43,229 bytes). The builder is SHA256
`bc00ba43635cd609e23879ff1a8fa4d83813aa80836a3309e93603f10fab52a3`
(16,440 bytes). The retained probe program and report are stored under
`validation/harness-shared-config-v2-journal-20261231/`.
The report records all exact source inputs and the interpreter identity.
To reproduce it, place the retained probe program at the root of a fresh
directory containing the four recorded source files at their relative paths,
and supply a fresh output directory as its sole argument.

## Boundaries

These exports are ordinary buffer functions. Request pointer values undergo
the unchanged numeric geometry checks; this harness does not authenticate
those integers as the actual buffer addresses. The protected boot allocator,
accepted-image custody, singleton-process ownership, configuration/bootstrap
ordering and shared-coordinator activation still need their real integration
proofs.

This campaign performs no privileged provider calls, physical heap operation,
policy bootstrap, loader invocation, guest execution or default-runtime
adoption. Its stack proof applies to the ordinary linked exports only.
Whole-runtime boot/syscall stack proofs remain separate. Full Linux
acceptance remains HOLD.
