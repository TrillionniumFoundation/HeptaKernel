# Fixed-root getcwd owned-frame offline checkpoint

This is an additive candidate on top of `a181c46a4054e4ff79b8a455dff246279cb6afc2`.
It does not install a new default runtime or replace the original checked
usercopy planner and transfer providers.

## Observed result

Both exact commands from the dedicated workflow pass:

```bash
python3 -I -S -B tools/author_disk_init_getcwd_owned_frame.py --check
python3 -I -S -B tests/test_disk_init_getcwd_owned_frame_contract.py
```

- 23 tests, zero failures and zero errors.
- 414 completed finite source walks, including mutation controls and directly
  selected post-provider source-block fixtures.
- 158 observed external-provider boundaries; every such walk stops before the
  provider, and zero provider results are injected to claim end-to-end copying.
- 52,507,168 complete-root bytes observed; 51,871,488 bytes actually compared
  against independent expected roots. These are deliberately separate totals.
- Zero native calls, privileged calls and guest executions.

`checkpoint.json` binds all candidate inputs and explains the counters.
`ci-execution.json` records exact argv, exit codes, elapsed times and log hashes.
`author-check.log` and `source-contracts.log` preserve the successful raw output.

## Isolation regression found and fixed

The first isolated author invocation could not import a sibling helper because
isolated Python intentionally omits the script directory from its search path.
Both executable entry points now insert their own repository-local helper path.
The ABI embeds author identity, so the first check after that fix correctly
refused the stale ABI; deterministic regeneration updated that identity while
preserving the HIA source bytes. Both failed logs remain alongside the final
passing output. The CLI regression itself now uses `-I -S -B` and verifies that
optimized Python cannot bypass the predecessor's assertion-dependent checks.

## Qualification boundary

These are actual offline runs of the retained HIA source, not native-code or
guest execution. Direct post-provider block fixtures do not establish actual
owned-buffer copying. Native compilation, checked prelink composition and a
real guest syscall campaign remain required before default-runtime adoption.
Mutable cwd, chdir, mounts and full Linux compatibility are not closed by this
fixed-root candidate. `full_linux_acceptance=HOLD` remains unchanged.
