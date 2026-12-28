# Typed ext2 descriptor lifecycle: ordinary native qualification

The new HIA owner integrates `close_range` with resident, directory and regular-file OFD bindings. Closing an inclusive descriptor range preserves aliases outside the range, and clears typed bindings only when the last reference disappears. `CLOSE_RANGE_CLOEXEC` changes per-descriptor flags and their owner mirror. Generation headroom is checked before publishing a multi-descriptor mutation.

The retained eight-object graph passes every one of its twelve complete export stack checks. The original 65,536-byte policy remains in effect; the largest requirement is 65,056 bytes. The fixed profile has eight descriptors, eight OFDs and one exclusive mutable owner. `CLOSE_RANGE_UNSHARE` remains unsupported.

## Observed results

| Stage | Actual result |
| --- | --- |
| Graph | 17 HIA compiler processes, 1 admission-gate call, 8 objects, 12 exports |
| Primary native | 2,588 attempts and returns: 2,498 isolated calls and 90 calls across 3 retained flows |
| Independent contracts | 519 attempts, returns and whole-context comparisons; offsets 0, 1 and 7; 36 reuse cycles |
| Selected successful native calls | 3,107 |
| Saved primary replay | 2,588 complete observations; 0 new subject calls, loads, compilers or gate calls |
| Earlier failed contract harness | 1 returned initialization call, then a Python bytearray/ctypes conversion failure; original report, source and logs retained separately |
| Total observed fresh calls, including that failed harness | 3,108 |
| Host Linux reference | 25 separate raw syscalls on Linux 6.18.64; no pinned-baseline execution claim |
| Controls | 7 altered saved-observation refusals, 6 loader-substitution refusals and 3 forbidden-process refusals; 0 compiled semantic mutants |
| Additional runtime | Source, model and loader controls pass on Python 3.12.3; 0 additional HIA subject calls |

The independent contract campaign compares complete live allocations and retains its event hashes. It does not provide the primary runner's complete saved-allocation replay; the 2,588 replay count must not be reported as 3,107.

## Retained evidence

- [receipt.json](receipt.json) binds the implementation, provider, ABIs, reports, tools integration and observed counters.
- [manifest.json](manifest.json) lists all 6,794 original files, their byte counts, modes, SHA-256 and Git blob identities.
- [selected-native-evidence.tar.xz](selected-native-evidence.tar.xz) preserves 64,494,075 uncompressed bytes in a 7,123,900-byte archive. Every member was read back after packing.
- [ci-integration-check.json](ci-integration-check.json) records the seven shell-block checks and both family Make expansions. It claims no hosted Actions success.

Archive SHA-256: `8b750de675cc38347eee33a19aa3456b417da2c1489218a54b5f97c1b181cb33`.

The archive includes the complete graph, all primary allocation observations, saved-reader results, successful independent contracts, the unchanged failed contract run, source snapshots, compiler qualification files, original logs and the separate runtime controls. Original absolute filenames are retained as archive members without the leading slash. They identify the original campaign; automatic replay after relocation is not claimed. The older pre-replacement campaigns had no recoverable terminal outcome and receive no execution credit here.

## Repeatable entry

The [shared Make rules](../../tools/ext2_typed_fd_v1.mk) expose source checks, qualified-tool restoration, complete graph build, actual native execution, saved primary replay and independent contracts. Use a fresh `TYPED_FD_V1_WORK` with `TYPED_FD_V1_FAMILY=lifecycle` for a new campaign. The [workflow](../../.github/workflows/native-ext2-typed-fd-v1.yml) runs flags and lifecycle separately and retains failure evidence.

This receipt qualifies the ordinary host composition. Default-kernel adoption, real process-table sharing, general final-release behavior, exec-after-setting-CLOEXEC and full Linux acceptance remain open. Any subsequent CPL3 qualification has its own source and execution identity.
