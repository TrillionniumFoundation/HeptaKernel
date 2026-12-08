# Common Linux low32 entry: native host and actual mixed guest

The actual Make targets completed with exit code 0 and **PASS** using the
unchanged Core, kernel and raw-capture toolchain locks and the already
qualified QEMU binary. The local compiler/emulator executables were restored
and hash-verified; these runs do not claim a new compiler bootstrap or remote
CI success. Full Linux acceptance remains **HOLD**.

The current qualification is **r3**. Independent review found that the r2
host harness's default buffer mode had a logical-start canary rather than
PROT_NONE flush against the start, so its `exact_start_and_end_guards` field
overstated that one aspect. The dedicated r3 `ExactGuardedView` fixes the
actual protection layout and both Make targets were rerun. The complete r2
history remains in `history/superseded-r2-artifacts.tar.xz`, with precise
scope and correction in `history/correction.json`; those historical runs
are not added to the current counts below.

| Campaign | Actual result |
| --- | --- |
| Native raw160 → canonical saved128 | 493 complete-frame cases |
| Protected native input/output | 986 start/end guards plus 12 inaccessible-address cases |
| Native snapshot → original return constructor | 640 full160 comparisons, full64 result and selected RCX/R11 |
| Host semantic controls | 10 compiled, normally returning controls detected |
| Normal PC / Q35 | 58 calls and 57 selected returns on each board |
| Actual syscall number coverage | 1, 3, 8, 17, 18, 32, 59, 60, 72, 77, 257; every captured RAX has nonzero high32 |
| Snapshot output canaries | 58 immediate before/after records per normal board, including exit |
| Actual publication | One real file-backed exec and one distinct CPL3 entry per normal board |
| Native scalar/lifecycle owners | 26 scalar and five lifecycle calls per normal board |
| Compiled guest controls | Two controls × two boards: real exec, exact wrong saved number, `-38` vs `-9`, exact CPL3 `UD2` |
| Static link binding | 42 native objects plus boot object, all four Linux memfd seals (`15`) |
| Linux comparison | Same 3420-byte high32 ELF executes and exits zero; high32 raw prefix and final file contents agree |

The entry reads the original raw160 as `readbuf` and constructs canonical
saved128 directly. The normal observer compares original raw160 before/after
every call, canonical saved128, complete selected160 returns, full-width
result RAX and RCX/R11. Exit has its own unchanged raw160 and full9024 terminal
state, without counting a return. The guest uses the unchanged downstream
dispatchers/owners and adds no syscall implementation.

`host-guest-r3-artifacts.tar.xz` retains every regular file from both actual
Make output directories, including isolated workspace sources, complete
native objects and binaries, all `.frames`/`.trace`/`.log` outputs, Linux
oracle, exact fixture derivations and reports. Its 1,362 members were reread
and matched against `artifact-index.json.gz`. The archive is 1,449,292 bytes.
The two compressed reports are exact copies of the final reports, and
`summary.json` gives counts and native/link identities.

| Artifact | SHA-256 |
| --- | --- |
| Complete archive | `70c516188fa6de9845ec91375ac8b8c2df9991fb518950bf36dacba8d9b72472` |
| Uncompressed host report | `299c9bb88542d830921dcc5c982f1fa8708d1fbb16f5c599c479b1bdb4416261` |
| Uncompressed guest report | `dce24df34d466ef91d31a82573eb0a8f1969b1a87f522518a4fb2ef16a9b7838` |
| Linux/guest published ELF | `64f0cbbae320bca24271e92a0130f10ae130fb0e33f0f3ad6387fae61a50efe2` |

```sh
make test-linux-vfs-entry-snapshot test-guest-native-linux-vfs-entry \
  HEPTA_COMPILER=/tmp/heptakernel-tools/core/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/tmp/heptakernel-tools/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/tmp/heptakernel-tools/syscall \
  QEMU=/tmp/heptakernel-runtime/qemu-system-x86_64 \
  QEMU_BINARY=/tmp/heptakernel-runtime/root/usr/bin/qemu-system-x86_64 \
  NATIVE_LINUX_VFS_ENTRY_HOST_OUTPUT=/tmp/heptakernel-linux-entry-build/snapshot-host-r3 \
  NATIVE_LINUX_VFS_ENTRY_GUEST_OUTPUT=/tmp/heptakernel-linux-entry-build/snapshot-guest-r3
```

Output directories must be new for reproduction. This independent profile
preserves the original raw/file-exec guard. Its explicit assembly
orchestration, single-BSP/exclusive ownership and unqualified IRQ/NMI,
scheduler, signal, SMP and broader syscall obligations are unchanged.
