# Ordinary waitid normal/siginfo composition support

This handoff contains two new Python source files. They qualify the frozen,
ordinary, owned-buffer composition of the normal waitid step and formatter.
They do not route a syscall or boot a kernel. No HIA/C compiler, component
native entry, h request, or Git write was performed while preparing these
files. Full Linux acceptance remains **HOLD**.

## Current source identities

| Source | Bytes | SHA256 | Computed Git blob |
| --- | ---: | --- | --- |
| `tests/task_waitid_normal_siginfo_step_build_support.py` | 28537 | `122f982e4f74c85578b8e482ff3dfcc535c5567d69d636c9d415a7344ee34547` | `8a18d10e2efa1ae34642293da5fcc99ab4e0b192` |
| `tests/test_task_waitid_normal_siginfo_step.py` | 63054 | `b1c8267d609013045e7d24de9f0d540c288aa5e4872daee5e83285bf611530e9` | `24a9280ba760ed67047bfdde21bb43f9bdb0f616` |

Paths above are relative to a complete staged source root. The actual local
files are in `composition-support111/source/tests/`. Revision 1 is preserved
in `revisions/revision1/`; its host SHA256 was `d7b74c50fd680a22d6aa5033615ab1ad8d8457b58d5ac91db1b0951600721cd2`.
Revision 2 changes only the host `run` function's counter/journal ordering.
All other 43 host function ASTs are unchanged. The first revision's reports
remain original records for that revision.

The composition's unchanged HIA/ABI/author/document Git identities are
`dc4b0d63c1e8316f8ca7abc92687acc5ba2981f9`,
`9e1207f11c4ad6406fd80d019844a1763c4fd3bd`,
`7aeb6a3f39aafc58419836187cad038139a10336`, and
`388d62a453ad47d128071bc56f0cc197c2cac635`. The normal and formatter HIA,
ABIs and Python support inputs are pinned independently in the new builder.
Neither original component source nor an old native report was modified.

## Builder behavior and remaining native obligations

`build` creates a new output directory. In the same immutable source root it
freshly builds and verifies the original three-object normal graph, freshly
builds and verifies the formatter object, and double-compiles the new caller.
The explicit final link order is caller, normal, admission, owner, formatter.
Old native reports are not accepted as replacement freshly built providers.

The final graph must actually satisfy five complete objects, fifteen ABI
records, six external relocations, nine complete exports and 4960 bytes of
metadata. These are still source-derived expectations until that build runs.
Every original object text byte is compared with the linked image; the checker
independently applies only the six declared rel32 displacements. It preserves
all metadata sections in explicit order and checks all nine newly decoded
exported stack graphs against `3 * (bound + 8) + 4096 <= 65536`.

The component source-to-object accounting is five completed identical pairs,
or ten successful source compiler invocations. This is the component-source
count; it is not a count of every internal prelink qualification tool process.
Compiler binaries, qualification records, complete source copies, compilation
stdout/stderr, gate inputs/outputs, shared library and decoded stack evidence
remain independently rechecked by the existing support routines.

`source_paths()` computes the required source union from the actual loaded
frozen support functions. Its complete returned set must be staged and bound.
An available superset count such as 196 is not a measured dependency closure.
No full-tree execution is authorized by this handoff.

## Host campaign and exact scope

The current campaign plans **1826** entries: 1803 original-graph entries,
12 exact provider refusal witnesses, and 11 deliberately changed caller
controls. The 14 controlled graphs each double-compile one complete changed
object and retain the other four objects; 28 is the corresponding completed
controlled-source compiler invocation count. No count in this paragraph is
an actual native execution result yet.

The plan includes 432 retained-root uses, 84 explicitly recorded request-only
refreshes and 5046 distinct owned allocations. Every declared length is
backed by its complete allocation. Guards are 64 bytes at both ends; complete
payloads, allocation tails and all private workspace bytes are archived before
and after each returned call. No request uses a fabricated unbacked huge
buffer extent.

The independent model uses original input bytes only. It checks composition
tail words in their complete u64 domain and retains the original normal
step's low32 scalar normalization. It covers all 256 exit-byte values for both
normal termination kinds; UID endpoints and high-bit rejection; unsupported
and invalid normal requests; ledger and authority failures; BLOCK versus
NOHANG and ECHILD; WNOWAIT observation/consumption; maximum epochs; stale
READY after actual earlier success and refusal; and full-u64 provider returns.
The selected child in this campaign is PID 29. Endpoint child PIDs and
success-to-bad-shape/tail histories are not independently claimed here.

The public predicate compares request bytes, live ledger128, public256 and
tails, including all 104 retained siginfo bytes. Private scratch is fully
saved. Specific algorithm-level private snapshots are additionally checked
for the staged ledger, normal result, actual-status context and staged
siginfo. The remaining normal-work scratch may vary; actual private bytes
must flow unchanged between reused allocations until the next component call.
These diagnostic snapshots do not enlarge the public ABI.

## Private consumption followed by ordinary refusal

The formatter-version control changes its context-version requirement to 2
in a separate complete formatter object. All other four complete objects are
unchanged. The composition still supplies context version 1. On a consuming
terminal input the unchanged normal step must first consume only the private
ledger and return zero. The controlled formatter then returns u64(-22).

Each witness requires the exact nonzero composition return, private state 3,
incremented private registry and consumed epochs, the original event epoch,
normal `consumed=1`, and the context's actual normal status 0. It also requires
every live-ledger and public256 byte to remain unchanged. Merely differing
from the original oracle is not accepted as proof of this witness.

Two further complete-object controls return `2^32`: one after the normal
step's private consumption and one after formatter staging. They verify both
full-u64 status gates and exact return propagation. There are four witnesses
per provider variant, crossing exit 0/255 with UID 0/UINT32_MAX.

Every provider witness is followed by the original graph on the same three
allocations, without resetting live ledger or workspace. The same request
then succeeds exactly once. The next stale request must return -11; an
explicitly refreshed request at the new epoch must produce ECHILD with six
zero siginfo fields while retaining the other 104 bytes.

## Recording, partial counts and saved verification

The host writes ATTEMPT before invoking a component. Immediately after an
ordinary return it advances the in-memory return count, then writes RETURN.
It saves and flushes complete raw allocations, advances the raw-record count,
then writes RAW. Only after all byte/status/address/source/text checks does
it advance verified/classification counts and write VERIFIED. Thus a journal
I/O exception cannot erase an already observed return, completed raw record,
or completed semantic verification from the failure report.

Each entry rereads frozen input identities and freshly parses the current
host and builder Python source ASTs before and after entry. Loaded complete
text is also checked on both sides. The host does not independently pin the
Python executable; the enclosing frozen execution request must bind the
released Python executable/runtime and isolated environment, as for the
previous ordinary component runs.

Saved verification requires all four journal events in order, every complete
raw record, every address/refresh/private-byte continuity obligation, all
compiler/source/object/gate/stack identities, the exact inventory and all
terminal counts. It adds no component entry or source compilation. A failure
retains its last phase, attempted/returned/raw/verified counts and artifacts.

## Actual source-only verification

`source-only-checks-revision2/source-model-check-report.json` records a fresh
check of the revised source. It contains 1826 comparisons against the
independent original normal model, 1163 comparisons against the original
formatter model, 994 rejected comparator perturbations and six rejected
continuity/early-commit perturbations. All 1826 synthetic records were saved
and independently reread. Their numeric addresses and substituted returns
are explicitly synthetic and are not native observations.

`phase-counter-revision2-report.json` tests five exact AST statement fragments
from the revised host with Python-only callbacks that raise a journal I/O
error. It checks RETURN, RAW and the three VERIFIED classifications. All five
retained the already completed phase counts. This exercised no ctypes root,
shared library, HIA object or component native entry.

Both source files reject optimized Python mode before project imports.
The source/model checker uses only extracted standard-library-only functions;
it does not import project modules. Source-only qualification does not close
the actual graph, stack, host-entry or default-Linux execution blockers.

## Interfaces for a later frozen execution request

Use a complete source root and new distinct output directories. These are
interfaces for parent review; no commands in this handoff were launched.

```text
<frozen-python> -I -S -B tests/test_task_waitid_normal_siginfo_step.py --prepare-only --output <prepared>
<frozen-python> -I -S -B tests/task_waitid_normal_siginfo_step_build_support.py --core-compiler <released-core> --disjoint-compiler-dir <released-disjoint> --output <native>
<frozen-python> -I -S -B tests/task_waitid_normal_siginfo_step_build_support.py --verify-only <native>/report.json
<frozen-python> -I -S -B tests/test_task_waitid_normal_siginfo_step.py --native-report <native>/report.json --output <host>
<frozen-python> -I -S -B tests/test_task_waitid_normal_siginfo_step.py --verify-only <host>/report.json
```

The unchanged composition author `--check` should precede these phases. The
outer driver must retain bounded phase timeouts, complete command and stream
records, exact published source bindings and terminal process receipts.
No historical partial Linux comparison, fault/usercopy result, scheduler
result, default dispatch result or guest boot result is attached to this work.
