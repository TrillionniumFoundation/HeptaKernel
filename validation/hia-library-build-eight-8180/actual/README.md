# Eight-component ordinary HIA build: actual results

The frozen request `03045d0ddd3ab30223d7dd0d08e1a654754e681c` completed three original commands exactly once on source commit `99a6dbcb1a554c9122e906fbdfac87fabc630cf8`.

| Original command | Original terminal | Result |
| --- | --- | --- |
| Inventory | `c22ff5`, exit 0 | Eight identifiers, fourteen exports |
| In-process fixture | `f937a3`, exit 0 | Fourteen cases, zero actual child processes |
| Ordinary Make module build | `1a3cdb`, exit 0 | Sixteen HIA compiler calls, eight complete objects |

[The original execution receipt](root-original-execution.json) preserves the three complete tool results, the original 38-input admission and the first complete fixture report read. [The build report](report.json) retains every original argv, cwd, environment, stdin identity, stream identity, exit, timing and canonical result. [The fixture report](fixture-report.json) is separate from real process evidence.

## Complete object results

Each component was compiled twice. Both complete stdout files equal its object and frozen expected identity; all sixteen stderr files are empty. The saved-data capture checked all eight exact source stdin copies, all thirty-two streams, all objects, all text and all 4,736 independently reconstructed metadata bytes.

| Component | Object bytes | Text bytes | Metadata bytes | Whole object Git identity |
| --- | ---: | ---: | ---: | --- |
| `bitmap-and` | 10064 | 8567 | 672 | `b134611afbdef31a04b9aa28b1d51a4a6585399e` |
| `crc16` | 3320 | 2217 | 352 | `c2c883c5040efd8268c636299fd7dbd2de7a9f22` |
| `crc32` | 6560 | 4735 | 992 | `10c698d1537477db66e40cae7cbe7c9128d14536` |
| `lcm` | 5248 | 3811 | 672 | `e5c62bf20820596f019067dbf1d59099d666643a` |
| `rational` | 9248 | 8133 | 352 | `4444eff9dc81bc2269cfb68ad4d94cb774d404b8` |
| `bitrev` | 4456 | 2625 | 992 | `fc42def1b39910329950cc059416bdd0f36a6733` |
| `gcd` | 3888 | 2803 | 352 | `fd5e1fa79f2769ce3069cf617f6d458eb4d7086b` |
| `int-sqrt` | 2848 | 1766 | 352 | `8ec8aff57f384a1ec1a1a0d59538f5195eb228e7` |
| **Total** | **45,632** | **34,657** | **4,736** | |

This run added zero GCC calls, zero native entries and zero guest entries. Separate native campaigns retain their own evidence: bit reversal has 790,752 entries, GCD has 244,588 returned checks and integer square root has 524,477 returned checks.

## Preserved fixture results

Seven prelaunch rejections cover an incorrect explicit compiler digest, changed compiler, changed source, existing output, dangling output symlink, duplicate selection and a source symlink.

The four original simulated failures remain FAIL records: exit 17, nonempty stderr, timeout and differing outputs. All four complete reports are individually retained under `fixtures/`; all ten simulated streams are in the archive. The timeout retains its partial stdout and simulated kill/wait counts. Five fake Popen instances and PID-zero sentinels are not actual processes.

Three selector-only cases accepted all eight components and rejected a synthetic ninth via both all-selection and explicit identifiers. These fixture cases executed no compiler.

## Full output delta

The delta retains the complete original `ordinary-output-01/`, `fixture-output-01/` and `root-original-execution.json`: **179 files, 69 directories, two symlinks; 250 members total**. Both symlink targets and every file/directory mode are preserved. [The complete post-custody record](post-custody.json) contains all per-member identities and all 38 unchanged input rows.

Local archive:

`/tmp/heptakernel-hia-library-build-eight-actual-seal-8180-01/complete-original-eight-output-delta.tar.xz`

Compressed identity: **121,960 bytes**; Git `9d041d0037e087563ffa7e4d95bdbfae81bf7f90`; SHA-256 `944138c3cf8c1cf9b29bc5b8f7c4df349a45a43766d272cb23f0e43af8fe483e`. Concatenate the three Base64 parts in listed order and decode. Every member was read back and compared. Only transport uid/gid/names/mtime are normalized.

The old five-component history remains unchanged. Shared qualification files were not recopied. The fixed manifest and source files in this eight-component run remain unchanged.

## Subsequent inventory and limits

The later published nine-component inventory adds [software population count](../../../docs/hia-library-hweight.md). Its separate request selected only `sw-hweight` and completed two compiler calls for one fixed 4,720-byte object. That later selected run is not contained in this eight-component archive. No nine-component all-build or new native campaign is inferred by combining the two runs.

The retained builder provides direct-child communicate/kill/wait and 120 seconds per compiler, not a whole-run deadline, subreaper ownership, realtime disk quota or hermetic SDK. Fixture cleanup is only test-double behavior. This package's capture executed no builder, fixture, compiler, ELF or guest. Whole-Linux acceptance remains **HOLD**.
