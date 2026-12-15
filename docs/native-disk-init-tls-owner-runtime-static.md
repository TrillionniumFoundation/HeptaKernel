# Complete static image for the versioned TLS timer

This independent source candidate combines the 103-object native layer,
the original 98-object runtime prefix, all four added TLS objects and the
new closed timer. It preserves the original default assembly and runtime
matrix. This authoring checkpoint has no execution credit.

## Required build and readback

`tools/build_disk_init_tls_owner_runtime.py` accepts the same original
thirteen compiler arguments and five TLS/mixed-gate arguments as the
102-object coordinator. Its independent workflow is
`.github/workflows/native-hia-tls-owner-runtime-static.yml`.
The thirteen original producer commands and three additional TLS producer
stages are unchanged after the explicit output-directory substitution.
All pins, released-lock requirements and the separate final Core compiler
for the mixed gate remain intact. The timer uses the original kernel
producer; no extra profile is introduced.

The new native layer verifies and saves the complete original 102-object
report, compiles the timer twice, and seals all 103 original objects for
the one generated assembly link. The two final images retain every
original object and metadata document. The bootcall composition observer
separately receives all 103 rows. The assembly has 31 direct native call
sites: the original 27, the three TLS calls, and the one timer adapter call.

All thirty original control/publication bindings remain required. Exactly
two are versioned: the request word selecting the timer adapter and the
timer-start callback receipt. Their original guard and operand rules are
checked by the previously pinned exact source adaptations. The complete
syscall callback binding continues to replace only the earlier changed
observer/NONBLOCK adjacency bindings.

## Native admission and four real stack proofs

The actual native mixed gate remains mandatory and separate from
`executable_binding`. It receives the preserved 102-object native report
and selects the same seven original closure objects, seventeen typed
records and eight external relocations. Its raw reference remains the
actual preserved runtime98 object. The new timer is a separately checked,
closed raw kernel object; no ordinary record is fabricated for it.

After the original physical report is recomputed from the actual image,
the coordinator requires these independent complete-image stack proofs:

| Stack | Unchanged reservation | Required computation |
| --- | ---: | --- |
| Boot | 65,536 | Original checker over the complete 103-object image |
| Fault IST1 | 16,384 | Original fault publisher/stop path and initial debt |
| Syscall | 262,144 | Independent full 103-row proof, original 224-byte entry debt and real callees |
| IRQ | 262,144 | Original terminal plus exact adapter and new timer: max(168,184+C) |

Every row retains `3 * peak + 4096 <= reservation`. The IRQ observer
mandates the complete syscall proof before it rechecks IF exclusion.
The coordinator uses that same full result; it never passes a partial
102-row executable inventory to an old whole-image checker.

The physical/publication proof, original setup success guards, complete
callback/normal-return transport and every reachable native function
are mandatory. The original IRETQ remains the only final capture return.
The fixed FMASK and exclusion scan are conditional static facts; actual
hardware setup and IRQ delivery remain separate obligations.

## CI scope and remaining work

The dedicated workflow uses its own narrow branch pattern and requires an
actual run on the exact source SHA. A branch creation alone is not CI
qualification. The recorder rereads native reports, gate receipt, all
four stack results, source Git blobs, saved inputs, tools and the complete
artifact set. Build errors retain their original logs and partial reports.
No provider library, privileged host subject or runtime guest is executed
by this coordinator. Ordinary producer qualification and the separate
mixed verifier are counted separately.

The old zero-GS timer remains byte-for-byte in the image. A versioned
owner-aware timer is selected, but normal CPL3 timer/SET_GS execution,
successful hardware activation, live owner authority and the complete
original runtime matrix are still required. Arbitrary user selector
changes, FSGSBASE, NMI, nested faults/IRQs, migration, SMP and concurrent
protected-root writers stay outside the stated bounded contract.

The current singleton identity and cache do not establish a general
task registry. Successful exec transitions and unknown arch_prctl
options remain HOLD. Runtime, nonzero-GS runtime and default syscall
158 qualification all remain false until their own actual integrated
evidence exists.
