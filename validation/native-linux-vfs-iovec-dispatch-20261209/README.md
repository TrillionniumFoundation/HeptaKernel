# Retained common-router vector host qualification

The final parallel Make invocation of `test-linux-vfs-dispatch` and
`test-linux-vfs-iovec-dispatch` exited **0**. Both reports are **PASS**. The bundle
is 18 native HIA objects, 37 ABI records and 21 external call relocations.

The extended campaign contains 890 vector calls, 4216 old-route calls with an
extended arena, 23 persistent mixed calls, 14 shape refusals, 9 protected calls
and 3 detected normally returning compiled controls. Its independent object and
vector model establishes visible semantics; direct adapter comparison additionally
checks all private bytes without claiming algorithmic independence.

The prior host suite passes 4336 directed comparisons (4081 independently modeled),
282 persistent calls, 81 protected calls, 282 actual Linux 6.18.64 calls and 4512
additional file/descriptor observations. All 33 returning compiled controls,
5 invalid-loan rejections and 2 actual parent-supervisor failure cases pass.

`execution-artifacts.tar.xz` retains **1554 files**. Every member was read back
and its size, mode and SHA-256 checked against `artifact-index.json`. It includes
the complete final campaigns, full native root observations, sources, objects,
control outputs, toolchain binaries and stdout/stderr. The earlier attempt's
diagnostic reports, input host driver and logs record its stale control-object
count assertion; that failed attempt receives no qualification credit.

```text
Archive bytes: 3,061,032
Archive SHA-256:
bebbad065b802ab7f8f2337e6e0b3eff107c81b58fad44900a08b5582140f267

Final legacy report SHA-256:
68d2f80f69fce15a0b5ef98065a3bad03dd14a19c37319a3130c3a2cf9a0b1f0

Final extended report SHA-256:
9d7dc29f71f90c3cea3bf8dff2851786a38adcc6f1040fdb0e68e7ca79310710
```

All 76 combined frozen host inputs were reread unchanged. This is bounded host
qualification, with **zero guest execution credit** and no remote CI success
claim. Actual PC/Q35 execution is retained separately under
[`native-vfs-iovec-guest-20261209`](../native-vfs-iovec-guest-20261209/README.md).
Full Linux acceptance remains **HOLD**.

`pack-evidence.py` is the retained packing and readback procedure. It checks
passing source-bound reports and their exact production object counts, includes
all files from the two supplied final campaign directories, and records the
prior diagnostic attempt separately. The exact Make command expansions are
preserved in the archive's `stdout.log`.
