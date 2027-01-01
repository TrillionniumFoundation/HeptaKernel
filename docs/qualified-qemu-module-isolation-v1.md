# Qualified QEMU module isolation

The file-exec workflow now launches the unchanged qualified QEMU through a
private mount namespace. The emulator, captured loader, libraries, modules,
firmware, manifest and original launcher retain all their published pins.

## Failure and cause

At main commit `3b588d19af66c48e1cb041f41afbed40c9f04fcd`,
[run 53110371644](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53110371644)
failed in `test_guest_file_exec_paging_mode.py`. Its ordinary file-exec
regression reached the real QEMU process, which loaded the host's
`ui-opengl.so` and `audio-pipewire.so` and rejected their different build.
The guest acceptance predicates were not the cause of this startup failure.

The original launcher already sets `QEMU_MODULE_DIR`. QEMU treats this as an
additional first search directory, then searches its compiled module
directory and its upgrade directory. The pinned QEMU binary contains these
unique, NUL-terminated strings:

| Literal | Byte offset in the pinned binary |
| --- | ---: |
| `/usr/lib/x86_64-linux-gnu/qemu` | 12,954,352 |
| `/var/run/qemu/%s` | 12,133,667 |

The preparation tool checks both literals and offsets in the exact
`d3c1a558…fe067` binary. The original runtime manifest independently supplies
the same compiled module-directory path.

## Isolation and retained behavior

`tools/prepare_hia_qualified_qemu_isolation_v1.py` checks all 171 runtime
files and their bytes and modes. It records the exact bubblewrap and Python
executables and their loader-resolved dependencies. The generated launcher
checks these identities again and refuses a changed input.

In the child namespace, the captured module directory is mounted read-only
at the actual compiled fallback directory. Fresh temporary mounts hide the
resolved `/run` and `/var/run` upgrade parents. The original qualified
launcher then runs with the original QEMU arguments. No host library or
module directory is edited, and no captured runtime file is patched.
Namespace failure has no unisolated execution fallback.

The selected CI host must provide bubblewrap, the existing compiled module
mount point and usable mount namespaces. The workflow keeps its host QEMU
package and adds bubblewrap; it does not rely on host modules being absent.
The isolation tool refuses an absent mount point before creating output.

The generated launcher preserves successful process exit codes 35 and 45.
The original file-exec, paging-mode refusal/retry, and O_TRUNC guest checks
retain their full acceptance predicates and their original underlying
emulator identity. The workflow adds a small PC/Q35 environment regression
before those existing campaigns.

## Actual validation

The [retained evidence](../validation/qualified-qemu-module-isolation-v1-20270101/README.md)
contains a fresh final campaign:

- Four actual PC/Q35 guests through the generated launcher, covering exit
  codes 35 and 45.
- Four actual guests using the production mount sequence after placing
  unmodified Ubuntu 8.2.2 GUI/OpenGL modules at the fallback path in a private
  fixture namespace. This is recorded as `foreign-masked-command`.
- Two actual unisolated-original startup controls in that foreign fixture;
  both reproduce the different-build module refusal.
- Three altered-report controls rejected by independent configuration
  reconstruction: changed module destination, omitted upgrade mounts and
  omitted dependency identities.
- Complete byte/mode checks of the 171 runtime files and original host and
  foreign module trees before and after the campaign.

The direct generated-launcher calls and foreign-fixture mount-sequence calls
are recorded separately. An earlier test attempted nested user namespaces;
the host refused that test arrangement. Its original failure observations
are retained separately, and it receives no final campaign credit.

The fixture consists of a small independently assembled Multiboot program
that performs an actual `isa-debug-exit` port write. It is an emulator
environment regression, with zero HIA compiler invocations and zero HIA
subject calls. These results do not establish file-exec kernel qualification
or full Linux acceptance. The full unchanged hosted file-exec campaign must
run on the new commit.

## Complete original workflow routes on desktop

A separate [desktop campaign](../validation/qualified-qemu-file-exec-desktop-20270101/README.md)
ran the unchanged original Make routes from
`f566310237b33cd01d6ddc125eb9d18bac403430` in a clean independent worktree.
Both commands exited 0: the combined `test-vfs-exec-image-native` and
`test-guest-file-exec-paging-mode` route, followed by
`test-guest-open-otrunc-native-entry`.

| Executed route | Recorded result |
| --- | --- |
| Native exec-image components | 1,685 checks |
| Ordinary file-exec regression | 18 QEMU runs, including eight expected semantic-control rejections |
| Current/historical paging-mode matrix | 16 QEMU runs; four historical wrong-mode publications and four current refusal/retry runs |
| O_TRUNC native entry | 22 QEMU runs, including twenty expected semantic-control rejections |

These are 56 actual PC/Q35 QEMU runs through the qualified isolated launcher.
The Linux oracles also entered the identical 3,089-byte ELF with actual
`execve` and matched 23/23 raw prefix calls, and matched 89/89 O_TRUNC raw
syscall calls. The original kernel compiler admission checked the complete
candidate, three compiler generations, B1/B2/B3 images and qualification
report against the unchanged lock.

The desktop interpreter was Python 3.12.3; the GitHub workflow requests
Python 3.14. This result does not claim execution of the hosted workflow and
does not replace the earlier evidence's hosted `UNEXECUTED` label.
The original reports retain `all_target_code_hia: false` and
`full_linux_acceptance: HOLD`.

The new archive retains all 887 build files, including compiled objects,
guest images, complete reports, original process streams and traces, together
with the captured source/support files and compiler qualification artifacts.
Its saved readback checks every archived byte and mode and reconciles the
recorded matrices without executing another compiler or guest.

## Commands

```sh
python3 -I -S -B tools/prepare_hia_qualified_qemu_isolation_v1.py \
  --runtime /qualified/qemu/runtime --output /fresh/isolated-qemu
python3 -I -S -B tests/test_hia_qualified_qemu_isolation_v1.py \
  --runtime /qualified/qemu/runtime --isolated-dir /fresh/isolated-qemu \
  --output /fresh/qemu-environment-regression
python3 -I -S -B tools/prepare_hia_qualified_qemu_isolation_v1.py \
  --verify-only /fresh/isolated-qemu
python3 -I -S -B validation/qualified-qemu-module-isolation-v1-20270101/verify.py
```

The final command reads the complete saved archive and rechecks the original
process streams, guest images, exact return matrix, module-mismatch controls,
runtime pins and helper dependencies. It executes no QEMU, compiler or guest.

## Successful hosted original regression routes

The complete [hosted run 53133331372](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53133331372)
at `1fb71dcf49d93d1da717f2313a36358a14680580` passes on Ubuntu 24.04 and
Python 3.14.10: 1,685 native checks, the original 56 file-exec/paging/O_TRUNC
guest runs, four additional isolation smoke guests, and the independent
23-call execve-prefix and 89-call O_TRUNC Linux comparisons. The workflow
loads Ubuntu's packaged Bubblewrap profile with its child capability
denial; every observed global restriction retains its original value.

[Original hosted artifacts and complete readback](../validation/qualified-qemu-file-exec-hosted-20270101/README.md)
retain both unsuccessful startup attempts separately from the successful
campaign. Earlier desktop counts and immutable preparation reports keep
their original meaning. This closes the observed hosted namespace and
module-compatibility blockers for these original routes; the reports still
record remaining assembly and whole-Linux acceptance `HOLD`.
