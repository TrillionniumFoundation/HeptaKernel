# Shared configuration v2: complete native qualification

The published configuration adapter and original configuration provider passed
the actual ordinary native campaign on 2027-01-01. This run began from
`5879c71587b75278354e450a90d376d467c9ddac` and changed neither HIA subject,
the Core/Disjoint compiler profiles, nor the original validation gates.

## Observed execution

| Stage | Actual result |
| --- | --- |
| Selected compiler restoration | Core, Views and Disjoint admitted by their original validators; 16 payload files and 9,873,885 payload bytes |
| Subject compilation | 24 compiler invocations, forming identical pairs for two objects in each of six graphs |
| Correct graph | Two native objects, three ABI records, one original-provider call relocation |
| Native execution | 246 correct calls and five calls to separately compiled incorrect implementations |
| Durable journal accounting | 251 attempts, 251 known returns, 251 complete observations; no unknown outcome or unfinished observation |
| Incorrect implementations | All five detected with complete observations |
| Correct graph stack | 22,672 bytes under the unchanged 65,536-byte ordinary-call capacity |
| Maximum control stack | 22,768 bytes under the same capacity |
| Independent saved replay | 57 journals, 61 compressed artifacts, 179 source inputs and all six graph bindings rechecked |

The 246 correct calls comprise 160 literal cases, 18 full-width declared-length
refusals, 12 calls across five retained allocation sequences, and 56 protected
child probes. Four separately recorded test-driver edits preserve the actual
retained-state transitions. Correct refusals preserve every root byte.

The native build and host subprocesses returned zero with empty stderr.
The saved replay also returned zero with empty stderr and detected no journal
accounting difference. It uses the original journal reconciler and source
oracle. An audit hook admits only the recorded `objdump` decoder and refuses
native library loads and other process execution. Its six static decodes
add no subject calls, compiler calls or guests. The initial replay wrapper
refused Python 3.13's `os.posix_spawn` backend for the permitted decoder;
the saved wrapper admits that same exact decoder through both subprocess
events. The native campaign and its reports were unchanged.

## Complete original files

`raw-evidence.tar.xz` preserves the entire native output tree, original
compiler restoration tree, all 179 source inputs and the replay program.
The manifest records each member's original path, bytes, mode and SHA-256.
Every archive member was read back against both the manifest and the original
file, including its mode.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `raw-evidence.tar.xz` | 1,439,268 | `9c6c27b1de4aeb1d4ebf9a38993a7c12cb467b5e3cfb1cfbd8f2379849763252` |
| `manifest.json` | 204,613 | `b42dea2daca7c218ca35ac709bba56e48415072ddea90f454db2aa73c72bd665` |

The archive contains 632 regular files and 78,674,033 unpacked bytes.
`archive-readback.json` records the complete byte and mode verification.
Standalone copies of the original build, host, restoration, replay and process
reports are provided for inspection. They retain their original contents and
absolute paths; the archive is the complete evidence, including all compiler
streams, objects, linked libraries, plain journals and compressed observations.

## Commands

The recorded build used:

```sh
/usr/bin/python3.13 -I -S -B tests/disk_init_shared_config_v2_build_support.py \
  --core-compiler /workspace/scratch/3644474c38b1/shared-config-toolchains-r1/profiles/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /workspace/scratch/3644474c38b1/shared-config-toolchains-r1/profiles/disjoint \
  --output /workspace/scratch/3644474c38b1/shared-config-native-r1/build
/usr/bin/python3.13 -I -S -B tests/test_disk_init_shared_config_v2_native.py \
  --build-report /workspace/scratch/3644474c38b1/shared-config-native-r1/build/report.json \
  --output /workspace/scratch/3644474c38b1/shared-config-native-r1/host
```

With the original paths and modes retained, the independent saved reader is:

```sh
/usr/bin/python3.13 -I -S -B validation/native-disk-init-shared-config-v2-20270101/replay-saved.py \
  --checkout /workspace/scratch/3644474c38b1/HeptaKernel \
  --execution-report /workspace/scratch/3644474c38b1/shared-config-native-r1/host/report.json \
  --output /fresh/shared-config-saved-replay.json
```

The output file must be fresh. The original reports, compiler profiles and
source roots remain required by the existing readers. A separate native run
uses its own fresh build and host directories and produces a new observation.

## Integration boundary

This result closes the ordinary configuration graph's compilation and native
execution gap. It performs zero loader, policy-bootstrap, privileged-provider,
physical-backend or guest calls. Request pointer integers undergo the existing
numeric geometry checks; actual pointer-identity authentication remains a
separate integration obligation. The boot allocator and accepted-image custody,
configuration/bootstrap order, shared coordinator activation, complete runtime
stack analysis and default-image adoption require their own real compositions.
Full Linux acceptance remains `HOLD`.
