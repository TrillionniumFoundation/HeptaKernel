# Qualified QEMU runtime recovery — 2026-12-23

The previously unavailable local QEMU runtime is now restored from the existing
committed three-part capsule under
`validation/native-ext2-dir-fd-owner-guest-20261222/independent-six-object-r2`.
The recovery preserves every original pin and installs no global packages.

The complete 24,656,740-byte archive was verified, including all 1,504 members
and 1,122,304,460 bytes in its 1,503 payload files. Only the 171 runtime files
were extracted, totaling 86,022,181 bytes. The retained manifest binds all
92 firmware files and 76 libraries/modules. All 50 paths resolved by the
captured dynamic loader point inside the recovered runtime.

The original runtime qualifier passes both before and after one actual
`--version` invocation. The command exits zero with empty stderr and reports
QEMU 10.0.13, Debian `1:10.0.13+ds-0+deb13u1`. This run performs **zero guest
executions, zero machine initializations and zero HIA compilations**.

## Pinned identities

| Artifact | SHA-256 |
| --- | --- |
| QEMU executable | `d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067` |
| Runtime manifest | `05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24` |
| Wrapper | `ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6` |
| Captured loader | `b2df024c2ba0a5885e975534a53531a4af5294a1427deb5518ceea2280e8fdd5` |
| Captured libc | `c66a84daaeb6dc9e981282f22685037ba36914860f749c45dff6ab4273f4ffde` |
| SeaBIOS | `fc6d2ea888862e6b26d53fb877ab712324726eb8f44eb6baf076c64a31f1c3fb` |

The executable and wrapper are available at:

```text
/tmp/heptakernel-qemu-recovery-1bc290c9ba72/runtime/usr/bin/qemu-system-x86_64
/tmp/heptakernel-qemu-recovery-1bc290c9ba72/runtime/run-qemu
```

These runtime paths are temporary. The original committed capsule remains the
durable source for restoration after an executor restart. Its whole-archive
SHA-256 is `5cb1129133fba5adec971ff8be7b83071876aec6996eeed768d42c5da793280e`.

## Evidence

`raw-evidence.tar.xz` retains all 71 original recovery files: exact commands,
outputs, statuses, source snapshots, runtime identities and failed-attempt
records. Its 118,608 bytes have SHA-256
`3c82eefa9e2ef1efba813386ca8b2ccabee642a3cddabfa96637adbc97dbd930`.
Every member was reread against complete original bytes and modes.
`receipt.json`, `runtime-qualification.json` and `key-identities.json` are exact
report copies; `manifest.json` gives the complete retained-file inventory.

The first tree-inspection timeout and the initial loader-list parser error
remain in the archive. The parser correction distinguishes the requested
interpreter name from the resolved runtime path. It changes no QEMU, loader,
library or firmware bytes and relaxes no qualification pin.

The artifact-access blocker is closed. Actual guest acceptance still requires
the chosen linked kernel image, device input, complete execution observations
and separate saved replay. No whole-Linux gate is promoted by runtime recovery.
