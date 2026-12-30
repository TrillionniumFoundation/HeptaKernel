# Typed descriptor status flags: native component qualification

The additive `ext2_typed_status_flags_v1` owner/provider graph passed a fresh
ordinary HIA build, all thirteen unchanged stack-policy checks, 661 native owner
calls, and an independent saved-observation replay. These are component results.
The default runtime is unchanged and full Linux acceptance remains **HOLD**.

## Actual results

| Boundary | Retained result |
| --- | --- |
| Fresh HIA compilation | 19 compiler processes: two identical compilations of each of nine objects, plus the native prelink gate compiler |
| Native prelink admission | One gate call; nine objects, 22 ABI records, nine relocations, thirteen exports, 7,328 metadata bytes |
| Complete exported stack graphs | All thirteen PASS under the original 65,536-byte policy |
| Maximum stack requirement | `native_ext2_dir_owned_replay`: 65,152 bytes, leaving 384 policy bytes |
| Native subject entries | 661 attempted, returned and completely observed calls; one admitted sealed library load |
| Native entry counts | 649 descriptor dispatches, three owner initializations and nine regular-file opens |
| Case structure | 499 isolated cases plus 162 retained-allocation calls across three 54-step flows |
| Native-run Linux reference | 140 separate raw Linux syscalls, PASS |
| Earlier independent preflight | Five model tests, PASS; a separate 140-syscall Linux reference run |
| Saved-observation negative controls | Ten modified observations rejected; zero compiled semantic mutants and zero extra native calls |
| Saved replay | All 661 complete observations rechecked; zero new subject calls, loads, HIA compilers, Linux reference calls or guests |

The two 140-syscall reference runs are separate executions. They are not part of
the 661 HIA owner calls. The graph build made no subject entry calls. Packaging
and archive readback made no compiler, subject or guest calls.

Every native call retains the complete backing allocations, including guards,
the entire typed-owner context and canonical mirror, the return value, and the
sealed-file/loaded-text checks. The saved replay reconstructs the exact case and
persistent request sequence from the independent model. Its ten rejection
controls cover return values, selected and unselected descriptor/OFD fields,
epoch changes, append state, canonical mirror, reply tail, immutable ext2 state
and partial overflow mutation. These are saved-observation controls, not native
executions of faulty HIA sources.

## Implemented behavior and remaining limits

The new owner keeps the original 128-function layout and adds an imported
two-word status provider at the existing fcntl dispatch fallback. The provider
combines the exact inherited owner-validation/refresh closure with the exact
renamed canonical `F_GETFL`/`F_SETFL` implementation. All existing source and ABI
files remain unchanged.

`F_GETFL` returns the normalized access mode, `O_LARGEFILE` and shared OFD append
state. For resident descriptors, `F_SETFL` changes `O_APPEND` in the shared OFD,
increments its epoch only on a real change, and refreshes typed epochs and the
complete canonical mirror. No-op setters succeed at the maximum epoch; a real
change at that epoch returns overflow without partial state mutation. Existing
unsupported-mask handling for `O_NONBLOCK`, `O_DIRECT` and `O_NOATIME` is retained.

The inherited immutable ext2 directory and regular-file readers require a zero
append field. Their requests to set `O_APPEND` therefore return `EOPNOTSUPP`
before any context or reply mutation. This is an explicit remaining Linux
behavior gap. No concurrent-owner contract, default boot-route integration,
guest execution, or complete fcntl/syscall coverage is claimed. The new exported
two-word provider was exercised through the inherited six-word owner dispatcher;
a separate direct-export admission campaign was not performed.

## Retained evidence

`raw-evidence.tar.xz` contains **2,072 regular-file members**, **39,777,603 logical
bytes**, and is **5,673,700 bytes** compressed. Its SHA-256 is
`878f716007b650e40095513e6e052524904e9437e55bcc2c0d4739f7823e7bd9`.
`manifest.json` binds every member's byte count, SHA-256 and exact POSIX mode.
The packer reopened the completed archive, rejected duplicate or nonregular
members, and compared every decompressed member byte-for-byte with its retained
input. `receipt.json` records the qualification totals and scope.

The archive includes all graph outputs, native compressed full-allocation
observations, the complete journal, replay report, independent preflight files,
all 386 graph/native-bound repository sources, all twelve new delivery files,
the 44-file ordinary-tool restoration, its receipt, the exact packer, and the
original public toolchain capsule and manifest. The original capsule is
`validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/raw-evidence.tar.xz`,
SHA-256 `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`,
with 455 original members.

| Saved report | SHA-256 |
| --- | --- |
| `graph/report.json` | `ae235d4723fbf6db448e89ab29dbb3d254a8a275432d72b7cd998e885c0df6b8` |
| `native/report.json` | `350b60590df662eef803aae53a058b4ac64453864fe095bbf602e95cff1aca39` |
| `replay/report.json` | `a3e2bfa1c8fe5c8c5794867c6c91ff9f0dcfb587611d85e9a4ce0e0abb98c343` |

This is a complete retention of the recorded component observations, **not a
tested self-contained restoration package**. Verifiers retain the original
absolute repository, artifact and compiler paths listed in `manifest.json`.
The pinned HIA executables and their restoration receipt are included. The host
Python executable/shared runtime and GNU decoder/linker remain external; their
identities are recorded in the original reports. The native runtime was
`/usr/bin/python3.13`, SHA-256
`889c603f0d17cb54060951bcf4c4f9b8c9ebd9e52b392c70209bbb9755d797d9`.
No fresh-location restoration or relocated replay has been run.

## Reproduction entry points

The new workflow, `.github/workflows/native-ext2-typed-status-flags-v1.yml`,
restores the locked ordinary tools, checks the author and independent model,
compiles the complete graph, runs the native suite and replays its observations.
The corresponding repository entry points are:

```text
tools/author_ext2_typed_status_flags_v1.py --check
tests/test_author_ext2_typed_status_flags_v1.py
tests/test_ext2_typed_status_flags_v1_model.py
tests/ext2_typed_status_flags_v1_build_support.py --help
tests/test_ext2_typed_status_flags_v1_native.py --help
```

The complete original commands, input identities, tool qualifications and
artifact paths remain in the retained reports. A successful future CI run must
be cited separately; these results do not imply that remote CI has already run.
