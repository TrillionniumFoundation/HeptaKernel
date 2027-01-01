# CPU interval numerical component — native evidence, 2027-01-01

Status: **NATIVE_COMPONENT_PASS**. This evidence closes execution qualification
of the ordinary-buffer numerical component only. It does not establish a
hardware time source, authentic current-task identity, syscall accounting,
scheduling integration, or a completed Linux kernel rewrite.

## Actual results

| Measurement | Result |
| --- | --- |
| Native target calls | 635 |
| Ordinary independent fixtures | 550 |
| Calls in retained state histories | 85 |
| Histories with persistent native state allocations | 4 |
| Complete HIA subject objects / exports / ABI records | 1 / 3 / 3 |
| External object relocations | 0 |
| Complete object machine-code bytes | 21,384 |
| Frozen source-closure files | 74 |
| Worst policy-required stack | 25,888 bytes |
| Stand-alone policy capacity | 65,536 bytes |
| Strict saved-data replay | PASS |
| Saved-data inconsistent-copy rejections | 8 / 8 |
| New target calls during saved verification | 0 |
| Guest executions | 0 |

The native campaign exited 0 in 7.031464968 seconds with empty stderr.
Its independent fresh saved reader exited 0 in 0.916814523 seconds.
The eight saved-data checks exited 0 in 1.2684035 seconds. Those checks use
ordinary Python copies of saved records, without loading the target library.

Two preliminary component compiler invocations and two qualification component
compiler invocations produced the same full object. No failed HIA compilation
or failed native target campaign occurred for this component. The admission
tool has its own compiler receipt; these four invocations are a subject count,
not a total compiler-attempt claim for the entire tool chain.

The subject source SHA256 is
d89096825f577a285535fb15a6ed2379ed11c78bcbd091f310f15c58a58a8aa2.
The object SHA256 is
736265b195e0f937131cf40b226f5af7c983712b4536891226912a2193da780d.
The complete text SHA256 is
759189e248e7fa7f71bff5fb27457005fa39435c4417d2fbfcc4b68773c832f8.

## Complete archive

cpu-intervals-native-evidence.tar.xz is 221,188 bytes with SHA256
d80f16cdb378e0916502772a0ca69d2d9c158693c7bf12d094ab19cc0668a222.
It contains 114 regular-file members totaling 4,952,835 uncompressed bytes.
manifest.json gives each member's original path, length, mode and SHA256.
Archive contents were reread and compared to every manifest member after
creation.

The archive contains all three original execution directories:

- native-r1: report, 635-call journal, loaded text before/after, complete source
  closure, compiled object and both compiler outputs, admission files, shared
  library, tool receipts, and full stack graph.
- saved-r1: original commands, stdout/stderr, exit receipts, and all saved-data
  check results.
- preflight-r1: preliminary HIA source, two identical compiler outputs, object,
  and actual compile report.

The execution directory also contains the actual native command, complete
stdout/stderr and terminal receipt. The recorded native report is 1,568,479
bytes with SHA256
0b163ebcccf94bbee6634d2f12d880f8e73bf066bfd142ebc007ab329b9caa13.

No extraction or replay instruction may rewrite hashes, recorded absolute
paths or report times to impersonate a different execution environment.

## Original environment and strict replay

The active, independent source copy is:

    /home/qian-qi/heptakernel-fdf862-cpu-intervals-source

It was copied without .git from the already checked-out independent worktree
at committed base 4ed46a124ee9fa53632a5e54c21bc3e437d1f363. Only the seven new
component files listed in summary.json belong to this implementation. Existing
project instructions were searched; no applicable AGENTS.md was found.

The compiler identities came from the previously executed desktop identity
component receipt and were checked against the repository's unchanged locks:

    /home/qian-qi/heptakernel-0095-work/production-baseline/toolchains/profiles/core/native-compiler-rebuilt-2
    /home/qian-qi/heptakernel-0095-work/production-baseline/toolchains/profiles/disjoint/compiler-rebuilt-2

The actual campaign used /usr/bin/python3.12, isolated mode -I -S -B. The
build receipt binds the exact Python, linker, nm and objdump bytes.

The original strict saved-reader command is:

    /usr/bin/python3.12 -I -S -B /home/qian-qi/heptakernel-fdf862-cpu-intervals-source/tests/test_task_cpu_intervals_v1.py --verify-only /home/qian-qi/heptakernel-fdf862-cpu-intervals-native-r1/report.json

The original inconsistent-record checker command is:

    /usr/bin/python3.12 -I -S -B /home/qian-qi/heptakernel-fdf862-cpu-intervals-source/tests/test_task_cpu_intervals_v1.py --saved-checks /home/qian-qi/heptakernel-fdf862-cpu-intervals-native-r1/report.json --output /home/qian-qi/heptakernel-fdf862-cpu-intervals-saved-r1/checks

That output already exists and must not be overwritten. A new reproduction
must use a fresh output directory. On a different host, rebuild with the same
qualified compilers to produce a fresh report; do not relabel this original
desktop execution.

## Scope and remaining integration

The caller supplies each timestamp and mode transition. Supplied task and
clock handles are equality checks, not authentication. The component provides
no clock sampling, process ownership or scheduler truth. IRQ time is a
separate numerical bucket; IRQ counts are never converted into CPU time.

The component preserves all bytes on refusal, keeps read-only roots unchanged,
rejects full-width owner/clock/revision mismatches, handles valid u64-max
timestamps, and allows frozen snapshots after exit. Its state-machine scope
excludes nested interrupts, scheduling inside an IRQ and concurrency.

The stack proof is a full stand-alone export graph under the unchanged
3-times-capacity-plus-4096-byte policy. Production syscall/interrupt stack
composition remains unproved by this campaign. All tests use valid ordinary
backing buffers and canaries. No protected-page, invalid-pointer or memory
fault execution is claimed.

A future integration still needs a continuous trustworthy hardware clock,
kernel-owned current-task lifecycle, real entry/exit/switch hooks and a full
runtime/guest qualification. Full Linux acceptance remains HOLD.
