# Owned-getcwd provider-binding regression

The new structural reader checks the exact candidate source, ABI and native
object, then invokes the original candidate, ordinary-provider, VM-frame and
copy-transfer verifiers. It reads and seals every complete object, binds the
candidate's 19 imports and 37 actual call operands, verifies the ordinary
providers' 10 internal relocations and checks the copy terminal's original-to-
renamed native binding. It requires the current newfstatat source, captured
compiler input and emitted object to agree. A stale label cannot replace
current-source evidence.

The result's scope deliberately excludes linking, displacement-range admission,
VM transitive runtime closure, execution and physical ownership. Those flags
must remain false and execution counts must be integer zero, not booleans.

## Fresh focused run

| Suite | Tests | Evidence type |
| --- | ---: | --- |
| Current newfstatat frame-oracle binding | 18 | Oracle projection and mutations |
| Owned-getcwd provider bindings | 42 | Explicit object fixtures and mutations |
| Owned-getcwd source contract | 23 | Finite source walks and mutations |
| Owned-getcwd build/readback contract | 34 | Mocked compiler/error fixtures |
| Total | 117 | Offline only |

The second post-reset attempt passes all 117 tests with its complete recovered
input inventory unchanged. The machine-readable report is
authoritative for the inventory count. The first attempt passed the 18 and
34 suites but stopped the other suites on missing recovered
`src/disk_init_arena_anon_zero.hepta` and
`tests/disk_init_getcwd_owned_frame_support.py`. Restoring those exact
content-addressed files repairs the input closure; no test assertion, source
guard or verifier was weakened. Both attempts' complete command logs and
outcomes are retained.

The 42-test suite runs the real metadata/ELF parsers and binding routines on
explicit synthetic object fixtures. Full-report assembly mocks provenance
verifiers and is named accordingly. The production candidate identity check
rejects the fixture object. Passing these tests **does not establish that the
current actual provider reports compose successfully**.

The earlier full 677-test joint run remains its separately published record.
A later partial-checkout 695-test target failed missing dependencies and was
interrupted by ephemeral-storage loss; it is not reported as a passing suite.
The present 117-test run is a focused recovery validation, not an invented
replacement for either full run.

Both new suites are included in the existing owned-frame offline workflow.
No compiler, native candidate, privileged provider or guest is executed by
these tests. See the [actual compiler checkpoint](../disk-init-getcwd-owned-native-20261221/README.md)
and [ordinary native campaign](../native-vfs-frame-full-20261221/README.md)
for those separate observations. Actual mixed-provider qualification and full
Linux acceptance remain **HOLD**.
