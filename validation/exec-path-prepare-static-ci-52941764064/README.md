# Successful complete 18-object static CI

GitHub run [52941764064](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52941764064)
completed with conclusion **success** at source commit
`0f5eaa98cfa12a531e08d68bbe8f8c657d50105d`.
The original compilation, strict stack-capacity gates, complete archive packing
and artifact upload steps all succeeded. This is a new CI execution; original
run 52937462963 remains failed.

## Verified outcome

The original CI performed 36 HIA compiler invocations for the full 18-object
graph, linked 23 cross-object rel32 calls and exposed 23 public exports.
Every one of the 390 build source inputs and 526 recorded build artifacts was
read back. The complete linked ELF is 564,744 bytes, SHA-256
`4f45aadb43b677bf22b0e4b962c07d9ed2382fc3f484b190a516a093907562a2`.

| Capacity | Original checker exit | Original result |
| --- | ---: | --- |
| 65,536 bytes | 1 | MARGIN_INSUFFICIENT |
| 262,144 bytes | 0 | STATIC_STACK_PASS |

Both results satisfy the workflow's explicit expected outcomes. Both reports
bind the entire actual compiled graph and instruction coverage. The maximum
synchronous invocation is 31,984 bytes including its external return address;
the existing three-times-plus-4096 policy requires 100,048 bytes.
All actual stack report artifacts and decoder streams are included.

## Original archive and Git source readback

Artifact 18320383661 is a 66,224,806-byte ZIP, SHA-256
`000356812bac14fc59e2aae21371c4f6c7b50f3ed89de857f9d7f98d2185d9c5`.
Its original XZ is 63,853,636 bytes, SHA-256
`49fe78b0d97d399308c7b1df13041ff6408cbad8ff018d31fe3edcf48bcfe270`.
The original index is 2,370,758 bytes, SHA-256
`05f87e34dbe96a63071ba4b966b22cd69b19601b48bed0b0ccfb8aebd6ff8291`.

All 11,332 original members, including 10,233 regular files and 1,099
directories, were fully restored and reread for bytes and modes.
Their total file payload is 311,949,998 bytes. The complete single XZ stream
and tar end padding were also checked.

The frozen checkout's entire 27,524-entry Git index matches the independently
fetched fixed source commit. All 9,052 materialized frozen source files match
their exact Git blob identities, original SHA-256 values and executable modes.

## Retained capsule

The 6,121,276-byte capsule has SHA-256
`92562b829a9e1f285e50bf714813a1e61ce599f881e60945a490f8d39ddedf07`.
Its 2,806 members contain 95,255,687 file payload bytes.

It preserves 2,675 original CI members: all 1,099 original directories,
every actual build/proof/toolchain output, and all invoked build source
inputs. All original compiler payloads remain included.
The 8,657 omitted regular files are exclusively additional frozen Git source
copies. Each has a full byte/mode identity and exact source-commit Git blob
in `reader/source-omissions.json`. No actual compiler output, build artifact,
stack report, decoder stream or original failure output is omitted.

The capsule also includes the full original archive index and context,
actual workflow/run metadata, complete new reader scripts and receipts,
original Git commands and source-tree outputs. Duplicate binary stdout from
the separate AI395 publication readback is identified in
`reader/duplicate-publication-bytes.json`; those exact 26 files are already
retained at commit `71ec5cb2954c443e840f3015292c5301bd12c2bb`.
All 26 remote file bytes were independently reread successfully.

The first post-download diagnostic print treated an integer member count as a
list, after both original ZIP entries and their hashes had already passed.
Its exit-1 status and original traceback are preserved in the host observation
receipt. The later complete archive, source/build/stack and Git readers each
exited 0. Neither this reader error nor its correction alters the successful
original GitHub workflow conclusion.

## Restore and scope

```sh
python3 -I -S -B validation/exec-path-prepare-static-ci-52941764064/restore.py --output /absolute/new/evidence-directory
```

The destination must not exist and its parent must already exist. The restore
utility checks the pinned index, all 32 transport parts, complete XZ stream,
canonical member paths, exact member set, file bytes and modes before writing,
then rereads every restored file. It executes no archived program.

The original CI performed zero subject native calls and zero guest executions.
Readback and restoration also execute neither compilers nor subjects.
No runtime or default stack was adopted. Live exec publication, frame ownership
integration, full caller/interrupt stack composition and Linux-wide acceptance
remain separate engineering obligations; full Linux acceptance remains HOLD.
