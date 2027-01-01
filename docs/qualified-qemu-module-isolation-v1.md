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
