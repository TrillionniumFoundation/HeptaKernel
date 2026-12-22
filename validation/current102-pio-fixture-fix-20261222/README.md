# PIO source fixture variable binding repair

The original CI run [51008385225](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51008385225), job 157480943004 at 808e6e41f84b6dbee0de5c92232b5857d19b6fc6, raised `UnboundLocalError` for `copy` in `ancestor_fixture` when building the synthetic ancestor's two-image fixture. The full decoded original job log is retained in the archive.

Only two lines change in `tests/test_disk_init_getcwd_owned_current_pio_runtime_support.py`: the comprehension occurrence index is renamed from `copy` to `occurrence` in the offset expression and its generator. The `copy` module remains available to the following `copy.deepcopy(rows)` call. All 19 assertions, production code, guest oracle, native compilation inputs and compiler locks remain unchanged.

## Actual local verification

The final restored-primary r3 run used Python 3.12.16, with its exact executable identity, command, source bytes, stdout and stderr recorded before and after. Both the original 37,954-byte source and the corrected 37,966-byte source passed all 19 existing tests. The original failure was observed in CI; it was not reproduced on this Python installation. This evidence does not infer which interpreter change caused the CI behavior.

The original source SHA-256 is `14c2ae2689368e210ca2efedcb0080fe75fadb701a205c1fa2d317bdceb1378b`; the corrected source is `b88eba0ced2101e5c7e597b6be67f2f7917945c974b51b09c33c5f380314d551`.

The first restored-environment attempt r1 failed on a missing imported test module before the test suite ran. After restoring those fixed-commit dependencies, r2 ran all 19 cases and retained one failure because its CLI entry file was still absent. That fixed-commit entry was restored before the fresh r3 invocation. Both failed attempts are retained unchanged. Tests performed before the environment reset are historical tool observations and are not substituted for the complete new r3 streams.

This source suite builds ordinary user stimulus inputs and exercises synthetic image records. It executes no HIA compiler bootstrap, native kernel function or guest and does not qualify a current102 image or transport. The after-fix CI run remains a separate result. Timings were collected during other authorized work and are not used as a performance comparison.

## Archive

`raw-evidence.tar.xz` contains original CI output, the exact executed r3 command, all r1/r2/r3 retained output files and both source versions. Its member manifest records every other regular member's byte length, mode and SHA-256. Packaging performs a complete byte-for-byte readback with no unsafe paths, links, special files or duplicate members. `readback.json` binds that manifest and the complete archive.
