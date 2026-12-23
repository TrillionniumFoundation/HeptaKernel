# Resolve runner paths at step execution

The first published workflow was rejected before any job started:
[run 51277897038](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51277897038),
head `04229ab8d2e3d7d480f2f46a8b4fe6ec77a74b0c`, conclusion `failure`, zero jobs.
Its job-level `env` referenced `runner.temp`, although the
[GitHub context availability table](https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#context-availability)
does not permit the `runner` context at `jobs.<job_id>.env`.

The workflow now resolves all four work/compiler paths in a shell step after
runner allocation and writes them to `GITHUB_ENV`. Following steps receive the
same paths under `RUNNER_TEMP`, outside the checkout as the existing Make
precondition requires. All qualification stages, pinned actions, permissions,
artifact capture and trigger filters are retained.

`report.json` records seven local checks. The exact initialization shell step
executed with a temporary path containing spaces; all four exported values
matched, and a graph-build Make dry run consumed those exact values. YAML and
shell syntax also passed. These checks perform zero subject calls and do not
claim a successful GitHub workflow conclusion. The earlier complete local
native and replay evidence remains attached to its original candidate.
