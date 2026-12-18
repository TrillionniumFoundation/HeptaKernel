# Complete106 CI source and Make preview evidence

This checkpoint adds the public CI launcher and workflow. It is based on
`3d282b5fc6bad2127f00188ec6ce27c4be43793a` and does not alter that frozen
runtime source or any existing build outputs. The two qualification collectors
and `tools/disk_init_fionbio_receipt_support.py` are supplied by the independent
collector change and must be merged before this workflow is dispatched.

The workflow preserves the original 25 prerequisite steps, 15 producer inputs,
qualified QEMU, 360-minute budget, and ordered 102 Make targets. It builds and
independently verifies a fresh106 image, observes the original604 Linux reference,
runs the original102 targets, and then reads every saved receipt together with
the additional FIONBIO and preserved NONBLOCK/DUPFD histories. Original102's
278 binding report is reused instead of running those controls twice. The final
collector receives a distinct history execution report and all 11 required
artifact reports. No complete runtime qualification is claimed by this source
checkpoint; full Linux acceptance remains HOLD.

## Actual original105 failure

The original105 matrix job `1a2863f7127-774e-3592` finished with RUNNER_ERROR.
Its serial cache test passed after 5449.333 seconds. The following extra-target
dry-run exited with SIGSEGV (-11) and empty stdout/stderr; the remaining101 and
extra guest targets were not executed. Its summary, failed command, cache report,
and original streams are retained without relabeling the matrix as successful.

The host's unchanged GNU Make4.3 reproduced the same failure under a new
read-only namespace: the namespace returned139. With exactly the same frozen
Make sources and target assignments, changing only jobs3 to jobs1 succeeded;
removing only dry-run output synchronization while retaining jobs3 also
succeeded. Those two successful outputs were byte-identical. A further bounded
preview set LC_ALL=C only for Make's trace output and successfully recovered the
four exact expanded recipes. No cache, runtime verifier, native compiler or
guest was executed by these diagnostics.

Only preview construction is changed in the parameterized desktop successor:
`/usr/bin/env LC_ALL=C make --dry-run --trace ...` omits the unique
`--output-sync=target` argument. Actual Make invocation, four desktop workers,
keep-going, target order, recipe arguments, and internal test timeouts remain
unchanged. The public CI runner uses the same preview construction and retains
the original CI two-worker default. All other desktop driver functions are
AST-identical to its preceding parameterized version.

## Actual new106 source-only preview

Job `1a286b5b955-774e-3c89` completed with exit0 on the frozen3d source.
The serial cache preview, remaining101 preview, and three FIONBIO target
previews all returned0 and every requested target had a recipe. Their dependency
graph contained107 selected targets. All131 Make/workflow source inputs were
hash-bound to the source freeze and unchanged afterward. Three recursive
aggregate targets were not selected or reachable from that graph. The earlier
preflight04 conservatively rejected their presence before running any command;
its original failure is also retained.

The CI parser independently reread the actual three outputs: it recovered
2,106,and5 recipes respectively, with complete equality to the saved ordered
plans and command Counters. This is only command planning evidence. It does not
mean that any of the102 runtime tests or FIONBIO guests have passed.

Local source checks parsed all28 workflow shell bodies, Python ASTs and YAML,
verified preservation of original prerequisite steps and artifact paths, and
checked the precise driver change. The earlier ordinary command logger check
preserves successful0, deliberate refusal7, and missing executable127 results.
A local stdout copy had one extra trailing LF; its failed SHA assertion and
the separately restored exact original bytes are explicitly retained.
