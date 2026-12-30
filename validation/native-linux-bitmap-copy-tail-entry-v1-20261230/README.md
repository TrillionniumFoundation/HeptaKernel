# Copy-tail Make entry and coverage record

The root Makefile and standalone bitmap fragment both expose
`qualify-linux-bitmap-copy-tail-v1` and `replay-linux-bitmap-copy-tail-v1`.
The qualification route selects the original source, independent model,
original-C provenance, complete native build, actual execution and audited saved
replay. The five-component aggregate includes this completed campaign.

`entry-review.json` retains four actual Make dry runs, including arguments with
spaces, and a real root-Make saved replay of the original copy-tail campaign.
The command, process exit, stdout, stderr, saved report and execution audit are
retained beside it. This replay reads all 9,475 HIA and 6,670 original-C call
observations using exactly 21 permitted static decoder operations. It performs
zero new HIA/C target calls, library loads, HIA compilations or guest executions.

The coverage ledger adds the published copy-tail component as checkpoint 275.
Every other coverage field, all source-family and syscall statuses, and all
whole-Linux acceptance gates remain unchanged. The root Makefile is byte-for-byte
unchanged from commit `c9a541c49e94015779b11c794dfa68134ccc7010`; its default is
the existing 102-object production entry.

These results qualify the explicit Make routes against the original retained
absolute paths. They do not establish fresh-location capsule restoration or
default-runtime adoption of the ordinary component.
