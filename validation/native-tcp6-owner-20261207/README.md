# Native TCP6 owner evidence

This archive qualifies the **standalone bounded passive TCP6 owner**, not a
general TCP stack, guest socket ABI, seven-protocol composition or automatic
retransmission. Full Linux acceptance remains **HOLD**.

## Final executed evidence

- Locked Core native host calls: **4,722**, split into 2,373 responses,
  1,601 accepted without output and 748 nonmutating refusals.
- Actual protected-page calls: **84**.
- Distinct independently compiled semantic controls: **8**, all rejected by the
  host full frame/state oracle and by both actual QEMU machines.
- Actual final QEMU executions: **18** (2 positive and 16 control executions).
- Every device run consumed all **179** inputs and exited normally with code 33.
  Each positive run produced **152** exact Ethernet frames and **180** exact
  status/guarded 640-byte records, including native initialization. RX/TX rings
  wrapped 11/9 times. Each run also checked 10 native PCI configuration calls.
- Sources were frozen before and reread after execution: **37** inputs in the
  final host campaign and **44** in the final device campaign. The dedicated
  workflow watches all those paths plus its Make/bootstrap entry points.
- The unchanged six-protocol public wrappers were independently recompiled:
  12,466 accepted / 18,741 refused protocol inputs, 289 mixed inputs and 23
  dispatch cases; unchanged atomic UDP6 behavior added 5,414 accepted / 1,602
  refused inputs. Nonempty auxiliary-view refusal remains intact.

The counts are finite executed fixtures. They are not production coverage,
percent completion or evidence of unimplemented TCP capabilities.

`native-original.tar.xz` contains the complete original `build/tcp-host-final/`,
`build/tcp-device-final/` and `build/passt-probe/` directories: model reports,
actual compiler objects and source copies, symbol-renamed objects, linked guest
images, all binary status/state and PCI observations, serial logs, wire records,
and the socket-route failure output. Its SHA-256 is
`77f1c7226f69af70c17dec71e25dc9c1e8fba4e305ec60bb1b6fe11a25c090e0`.

The qualified HIA source SHA-256 is
`fa56e771f6d41495c5bd60166fd1fa76be390c6d719da4a8dbbefc260272b66d`.
`summary.json` records the counts and archive identity; `environment.json`
records the actual compiler, QEMU binary/wrapper and passt hashes. Validation
ran on a working tree whose exact source bytes are bound by the reports; the
old uncommitted parent commit is not represented as the validated source tree.

## Reproduction

Run `tests/test_net_tcp6.py --compiler CORE --output NEW_DIRECTORY` for native
byte/state/guard/control and unchanged-wrapper checks. Run
`tests/test_net_tcp6_qemu.py --compiler CORE --kernel-compiler-dir KERNEL --qemu
QEMU --output NEW_DIRECTORY` for both devices and all controls. The corresponding
Make targets are `test-net-tcp6-native` and `test-net-tcp6` in
`tools/net_tcp6.mk`. `make -n -f Makefile -f tools/net_tcp6.mk` was also checked;
the parent integration adds the include to the main Makefile.

Early WIP and preliminary host snapshots on this branch are retained as history.
An intermediate device campaign exposed a missing established-state witness for
the ACK-beyond-NXT control; the script was corrected to exercise established and
partial-ACK states. Only the final complete reruns above are counted here.

## Socket route and remaining boundaries

An ordinary high-port IPv6 Linux socket route through the downloaded passt binary
was attempted. Passt exited before opening the guest backend with “Failed to get
netlink socket”; a direct `AF_NETLINK/NETLINK_ROUTE` probe returned `EPERM`.
The route remains **BLOCKED**, with **zero** guest socket connections credited.
The successful QEMU evidence is an actual external Ethernet peer, not a host
socket substituted for a guest network implementation.

No timers, automatic retransmission, congestion controller, active open,
connection table, guest socket ABI, receive reorder queue or full IPv6 extension
handling are claimed. The independent IRQ delivery work and the existing six
protocol stateless entry remain separate from this standalone owner checkpoint.

## Main integration

The fresh main Make campaign repeats the complete host and 18-run device
qualification. `main-integration.json` binds its compressed original files,
full reports, manifest, source comparison and independent contract review.
The original and repeated campaigns validate the same bounded behavior.
The new top-level Make include was exercised. The workflow adds trust only
for its three explicitly checked-out workspaces. Full Linux acceptance remains
HOLD; the recorded Linux socket route remains BLOCKED.
