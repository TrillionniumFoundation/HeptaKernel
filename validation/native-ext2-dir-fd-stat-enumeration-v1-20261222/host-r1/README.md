# Ordinary directory fstat and enumeration: host evidence

This cohort contains 509 actual ordinary native calls and a separate saved verification of those same 509 observations. The native job was `1a29fd814c6-d253-d50c`; the saved job was `1a29fd91cb5-d253-d534`. Both authoritative process records show exit 0. Saved verification made no library loads and no native calls.

## Coverage and boundaries

The 401 continuous calls use eleven retained sets of four allocations: image, 1,336,192-byte owner, 122,880-byte system, and 4,096-byte stat output. They include eleven actual initializations, thirty-three actual opens, alias/shared-offset and independent-open behavior, directory walks, close/reuse, and 221 nr5 calls. Each call compares all four buffers and both 32-byte guards for each allocation; the next call consumes the actual preceding state. The 28 completion-field writes are scripted protocol inputs. They are not real usercopy.

The other 108 calls use explicitly model-established isolated states: 52 original fixture probe/replay calls from 34 specifications, plus 53 protocol refusals and three positive protocol steps. These states do not receive native-open or allocation-transition credit. Twelve observer/caller comparison controls are synthetic checks, not compiled HIA mutants.

The native load boundary records three attempts, two successful ctypes.CDLL returns, and one admitted library; two negative controls execute no subject entry. All nine exports and the whole loaded text are bound to the sealed ELF, with full text checked before and after every call. Successful CDLL returns are a loader count, not proof of distinct loader mappings.

Both native and saved phases read the same complete 319-file source closure. Their two decoder processes each belong to full original graph verification. The host phases perform zero HIA compilations, zero admission gate calls, zero guest boots, and zero privileged operations.

## Raw evidence and dependency

`raw-evidence.tar.xz` begins with a complete manifest. It preserves every current native/saved output, full compressed before/after/caller buffers, all 509 observations and 1,018 begin/return journal events, complete source snapshots, loaded text, load controls, actual launch/environment records, and original durable process streams. It also contains the original B2/B3 source-only history capsules and their complete readbacks. The old source-only qualification labels and failed archive-launch record remain unchanged.

The six-object producer is an exact external dependency: commit `fc422a8e18893b08ff3708b12af487504cb3dc4f`, directory `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3`. Its archive and manifest identities are recorded in `external-dependency.json`, along with the exact graph report consumed here. The producer has six objects, fifteen ABI records, six relocations, nine exports, and 4,992 metadata bytes. Its original stack policy is unchanged: probe requires 65,248 bytes and replay exactly 65,536 bytes. Earlier R1/R2 graphs failed their stack gates and were never loaded.

`readback.json` records full archive-member comparison against the original source bytes and modes. `record-integrity.json` separately checks all 716 stored buffer files (876,666,624 uncompressed bytes), complete observation/journal matching, guards, and retained allocation identities. This packaging check executes no model or native function; semantic replay is the already completed official saved phase.

## Reproduction

The runner is `tests/test_ext2_dir_fd_stat_owner_v1_enumeration.py`, SHA256 `84f6b185f4b35f4f4e181ef863906627b15fbca7cef5b6535f7eb9ca63eab969`. Run it in a fresh isolated Python process with `-I -S -B`, an explicit existing private mode-0700 `TMPDIR`, and a fresh absolute output directory outside the source tree.

```sh
python3 -I -S -B tests/test_ext2_dir_fd_stat_owner_v1_enumeration.py --source-only --output SOURCE_OUTPUT
python3 -I -S -B tests/test_ext2_dir_fd_stat_owner_v1_enumeration.py --graph-report NEW_QUALIFIED_GRAPH_REPORT --output NATIVE_OUTPUT
python3 -I -S -B tests/test_ext2_dir_fd_stat_owner_v1_enumeration.py --verify-only NATIVE_OUTPUT/report.json --output SAVED_OUTPUT
```

The report paths and tool/source identities are intentionally strict. Archival reports retain their original absolute paths; arbitrary relocation is not silently accepted. A new checkout must produce its own qualified graph and fresh reports with the established producer and full validators.

This ordinary host result does not establish physical grants, allocation transitions, CPL3 capture, actual usercopy, default-runtime adoption, or complete Linux acceptance. No previous guest qualification is counted here.
