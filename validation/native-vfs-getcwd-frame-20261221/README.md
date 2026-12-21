# Fixed-root getcwd frame complete-root regressions

This additive checkpoint preserves the canonical frame source and ABI from
`1d3c34e796ecff3f18d78bf6d7f0a998d8a4d4cb`. It does not replace the earlier
[reversible-author checkpoint](../native-vfs-frame-getcwd-20261221/README.md).

## Observed results

| Check | Result | Execution boundary |
| --- | --- | --- |
| Complete callback-contract workflow | 620 tests, 25 suites, three author checks: PASS | Offline contracts |
| Added frame suite | 29 tests: PASS | Finite source interpretation and negative controls |
| Independent complete-root replay | 761 cases, 13,637,712 bytes: PASS | Seven HIA source functions; zero oracle calls during execution |
| Fresh host Linux reference | 60 calls, 48 successes, 12 ERANGE: PASS | Owned-buffer libc syscall reference, not HIA |
| Saved Linux receipt validation | PASS | Zero additional syscalls or workers |

The source replay observes 241 successful cwd publications, 112 ERANGE,
62 EFAULT and 346 outer refusals. The source trace digest is
`53b71b4d41208adde72683f1df2cccf14d6a28aed3ce218aa459daee2a89a4b8`.
The executable source hash is
`25ffda3eaa5a0b9c55ed7351c58161557cce8decdd1ca2d59026bae5a118bba6`.
The all-offset oracle sweep is separate from the source campaign's 30 sampled
output positions. A finite source walk is not native execution or a proof.

## Retained evidence

- `checkpoint.json`: exact source and evidence byte identities.
- `offline-regression.json` and `offline-regression.log`: all 28 commands,
  exit statuses, counts, timings and raw combined outputs.
- `source-execution.json`: independent complete-root replay and digest encoding.
- `linux-reference-receipt.json`: original sealed live-worker stdout.
- `linux-reference-validation.json`: semantic readback with no new live calls.

Run `python3 -I -S -B tests/test_getcwd_frame_contract.py` for the focused suite.
The complete command list is in `.github/workflows/callback-dispatch-contract.yml`.
The default Linux-reference command is offline; `--live-reference` explicitly
opts into its bounded worker. The reference's recorded host version is not the
pinned Linux 7.3.4 baseline.

The pre-reconnect incomplete regression attempt is not counted. This checkpoint
contains the newly completed run after the working tree was restored and exact
source identities checked. Native frame qualification is tracked separately;
no native or guest execution credit is assigned by these receipts. The native
host harness is wired to the new fixture helper but still requires its own
admitted runtime and actual execution. General cwd, owned usercopy and full
Linux acceptance remain open; `full_linux_acceptance=HOLD`.
