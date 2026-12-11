# Native HIA supervisor user-copy qualification

This capsule records the separate fixed-window native user-copy component on
the parent `25ad8b84723c0dace70bd6191b01997bfa2e5672`. It does not close a
whole-system Linux acceptance gate or a complete syscall obligation.

| Qualification | Observed result |
| --- | --- |
| Production guest campaign | 37 cases on PC and Q35: 74 executions PASS |
| Recovered supervisor page faults | 30 actual native-handler recoveries |
| Subsequent resident-copy checks | 4 PASS after earlier fault recovery |
| Independent observer controls | 2 production baselines and 6 source-compiled control executions PASS |
| Distinct detected control changes | Wrong prefix, RAX/RBX restore swap, R10/R11 restore swap |
| Compiler generations | B1/B2/B3 identical; two empty-PATH standalone rebuilds identical |
| Compiler admission/regression | 45 malformed programs refused; 8 existing kernel outputs unchanged |
| Artifact retention | 3,474 archive files independently reread against size and SHA-256 |
| Full Linux acceptance | HOLD |
| Remote CI | Not observed when this capsule was created |

The three observer controls change only a result or register restoration.
They leave the admission guards unchanged. All eight control-campaign runs
complete normally; the observer identifies the intended mismatch while the
other output and original hardware fault frames remain equal.

## Files and archive layout

- `summary.json`: compiler identity, source-input hashes, test counts and scope.
- `artifact-manifest.json`: each archive member's size and SHA-256.
- `evidence.tar.xz`: exact compiler and guest evidence, including executables,
  generated source, object files, linked images, logs and decoded observations.

The archive has these roots:

| Root | Contents |
| --- | --- |
| `compiler/` | Release-2 compiler, native generations and qualification receipts |
| `production/` | Both-board production images, logs, observations and report |
| `controls/` | Independent observer-control compilers, images, logs and report |
| `environment/` | QEMU package/binary/firmware identities and prerequisite compiler receipts |

Archive SHA-256:
`ec0294a65e25a91bf7a08f89fdf1c7510bff2c87ad9f0083f59226cd18b2e7e7`.
Archive size: 1,153,096 bytes.

See [the component contract and reproduction commands](../../docs/native-usercopy.md).
The transport uses a fixed two-page user window, a resident kernel buffer and
single-BSP synchronous execution. Bootstrap and observation are explicitly
non-HIA fixture code. General process ownership, SMAP/SMP, concurrent unmapping
and VFS composition are outside this capsule. No full Linux completion claim
follows from these component results.
