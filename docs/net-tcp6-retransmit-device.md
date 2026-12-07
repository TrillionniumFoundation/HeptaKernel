# Native TCP6 recovery using real PIT time and e1000 DMA

This qualification connects the native bounded [TCP6 retransmission owner](net-tcp6-retransmit-native.md) to the actual QEMU PIT0 and e1000. A guest worker reads a native admitted clock epoch, asks HIA whether a timeout expired, submits the HIA-produced packet through the native split TX queue, and reports completion only after the native queue observes the real descriptor DD bit. An independent raw Ethernet peer withholds selected acknowledgments and subsequently acknowledges the retransmitted bytes. Both the `pc` and `q35` machines execute these paths.

The NIC uses the existing **polling** split queue in this profile. PIT0 IRQs still enter the native kernel register-frame capture, native clock dispatcher and native interrupt return. This qualification does not integrate automatic retransmission into the coalesced NIC INTx worker, a Linux socket peer, or a guest socket ABI. The seven-protocol composed endpoint is also outside this profile: packets are handled by the original native bounded TCP6 owner.

## Sources and ownership

| File | Responsibility |
| --- | --- |
| `src/net_tcp6_retransmit.hepta` | Existing pure HIA timeout state, submission generation, sequence interval and retransmitted packet bytes; unchanged by this device increment. |
| `src/net_tcp6_retransmit_clock.hepta` | Original native PIT/IRQ bodies, two bounded rearm call-site changes, the bounded rearm helper and native NIC interrupt disable operation. |
| `src/net_e1000_split_queue.hepta` | Existing native RX poll/release and independent TX submit/DD completion checks. |
| `tests/fixtures/net_tcp6_retransmit.S` | Bounded test transport: original boot setup, native-call scheduling, buffer views and a retained submission ticket. |
| `tests/fixtures/tcp6_retransmit_observer.inc.S` | Read-only snapshots of native timer calls, real descriptor observations and sleeping-worker registers. |
| `tests/test_net_tcp6_retransmit_qemu.py` | External Ethernet peer, full wire/state/clock/descriptor observers and actual compiled timer defect controls. |
| `tests/test_net_tcp6_retransmit_clock_retry.py` | Separate actual PIT late-count, bounded exhaustion and pending-IRQ refusal controls. |

The assembly transport writes the timer's 32-byte command prefix, which is the documented caller ABI. It never writes the 128-byte persistent timer suffix, chooses an expiry threshold, increments a timer generation or constructs a retransmitted packet. Those decisions remain in HIA. The fixture's exact derivation from `net_e1000_pit_clock.S` is checked through `tests/net_tcp6_retransmit_fixture_changes.json`.

The source inherits the original PIT/IRQ bodies byte for byte after expanding the export list and replacing the two `clock_arm` calls with `clock_retry_arm`. The original arm function still admits only a real count between 58,976 and 60,000. Native `f15` verifies IF is clear and the old NIC IMS mask is exactly `0x81`, disables the NIC mask, clears the observed ICR, and verifies IMS is zero. It does not disable PIT interrupts. Existing NIC IRQ setup still establishes the PIC/IDT route; no NIC IRQ is credited in this polling campaign.

## Actual automatic retransmission sequence

After each native TCP input, `ACK_SYNC` adopts the current owner interval. A fresh transmitted SYN or data/FIN flight therefore has an HIA-issued nonzero submission generation in `AWAITING_TX` mode. The worker copies that generation and its UNA/NXT sequence interval **before** calling native `net_submit`. It retains those sixteen bytes until native `net_tx_done` reports DD. `TX_DONE` receives that retained ticket, rather than a ticket reread from potentially newer timer state.

A timer is armed only after that completion. With no RX frame ready, the worker reads a real native PIT epoch and invokes `POLL`. A zero result leaves the output unused and the worker sleeps. A positive result is the complete HIA-generated Ethernet/IPv6/TCP frame and authorizes submission of that packet. The new retry starts in `AWAITING_TX`; its next deadline begins only after its own actual DD completion. Independent observations bind the timer call, retained ticket, descriptor command/length/status, TDH/TDT and complete transmitted bytes.

The worker currently serializes TX completion and subsequent RX handling. Consequently this hardware campaign proves the actual completed descriptor and saved-ticket path, but does not claim to exercise an ACK arriving at the native owner before a delayed old DD completion. That interleaving is covered by the separate independently reviewed native host campaign, whose earlier failing candidate and repaired generation-ticket tests remain archived.

A clock read returning `BUSY` because OUT is high or IRQ0 is pending never becomes a timer timestamp. The worker sleeps to let the native IRQ dispatcher settle the real pending interrupt, then reads again. An invalid clock result fails the campaign. It does not substitute a host-supplied elapsed time.

## Conservative clock and finite rearm

For two admitted epochs, the lower bound used by the timer is:

```text
max(0, later_epoch - earlier_epoch - 1) * 58,976 PIT cycles
```

The first partially elapsed window is excluded. With the profile's 1,193,182 Hz clock, a one-second deadline requires 22 epoch increments; a two-second deadline requires 42. The original PIT dispatcher admits epochs only from actual IRQ0 service with its expected PIC in-service state and expired OUT state. It retains the complete native interrupt frame and accepts a successful rearm count before publishing the epoch.

A longer initial campaign hit the original clock's strict rearm refusal during the data recovery scenario, after successful wire retransmissions. That failed run is retained as unqualified evidence. Its exact native failure path shows that `clock_arm` returned zero; the old helper did not record the rejected count, so the failure is not assigned an invented count value.

The new `clock_retry_arm` permits at most eight arm attempts. After an arm failure, it retries only while the actual PIT status is exactly active mode 0 (`0x30`), IRQ0 is not pending in the PIC IRR, and fewer than eight attempts have been used. An expired or pending window is refused immediately. Exhaustion returns zero. Neither the retry helper nor a failed arm increments an epoch. Restarting a still-active, uncounted window can discard elapsed time, making the time lower bound more conservative; it cannot create elapsed-time credit.

An expiration racing the status/IRR observations can leave a stale pending interrupt after reprogramming. The unchanged dispatcher/reader guards subsequently refuse the incompatible pending/OUT state. This profile preserves that failure behavior rather than admitting a fabricated epoch. It does not promise bounded scheduling delay or an always-successful clock under arbitrary host pauses.

Separate native controls wait on real PIT port reads before the original arm function's count read. They retain its `58,976..60,000` comparison and the production retry control flow. They do not write a simulated epoch, a fake count or the clock state:

| Control, on each board | Required observed result |
| --- | --- |
| First active window becomes too late | A real count below 58,976 is refused; a later fresh arm is accepted; prepared epoch remains zero. |
| Eight active windows become too late | Exactly eight real rejected attempts, return zero, all 128 header bytes still zero, record area and canaries unchanged. |
| Real window expires with IRQ0 pending | Actual OUT high and IRR0 pending, one rejected attempt, return zero, no header or epoch publication. |

The control polling loops themselves have a finite one-million-iteration bound. An inability to observe the required actual device condition fails the test; a timeout is not accepted as a successful refusal.

## Peer scenarios and negative controls

The complete target runs sixteen board/case pairs: ten transport cases and six clock-rearm controls.

| Transport case | Independent peer action and required native behavior |
| --- | --- |
| SYN recovery, on both boards | Receive and discard the original SYN-ACK without acknowledging it; observe a native retransmitted SYN-ACK after at least 22 epochs; complete the handshake, echo data/FIN and final acknowledgment. |
| Data and partial-ACK recovery, on both boards | Establish the connection; discard the original 61-byte data+FIN echo without acknowledging it; observe the one-second retransmission; acknowledge only the first 30 bytes; observe the remaining 31 bytes plus FIN after the two-second deadline; acknowledge completion. |
| Credit the first partial window, on both boards | Execute an actual compiled timer defect and detect its premature transition from the complete native timer-state records. |
| Retransmit acknowledged prefix, on both boards | Execute an actual compiled timer defect and detect incorrect retransmitted sequence/payload bytes after the partial ACK. |
| Omit retransmitted FIN, on both boards | Execute an actual compiled timer defect and detect its incorrect TCP flags and complete wire bytes. |

The raw socket endpoint actually observes each original packet before choosing not to acknowledge it. This is controlled receiver-side loss/ACK suppression, not evidence that a physical link dropped a packet. No Linux socket peer participates in this qualification. The peer generates new addresses, source ports and data after the guest image is compiled; it does not inject native clock, timer or TCP-owner state into the guest.

The sequence values deliberately cross the 32-bit TCP sequence wrap. Every original and retransmitted frame is checked in full, including Ethernet addresses, IPv6 header, TCP checksum, sequence/acknowledgment numbers, flags and payload. Each received frame's complete native 640-byte owner state is compared with the independent owner model. All timer calls are compared with the native campaign's independent model, including quiet calls and the entire persistent suffix.

Each admitted timer timestamp is paired with an actual clock-read record. Every real PIT interrupt is paired with the complete QEMU CPU event, the native captured frame and the pre-sleep register snapshot. Normal completion requires the exact named `completion_fault` address, a hardware-origin vector 6 fault at CPL0 with error zero, and a complete raw diagnostic frame matching the CPU event. A crash, missing packet, arbitrary vector 6, unexpected terminal address or timeout cannot qualify a defect control. The compiled defect cases must finish the same external transaction and be detected by their state or wire mismatch.

## Reproduction and custody

With qualified Core and kernel-RF compilers and the pinned QEMU launcher/binary:

```sh
make -f Makefile -f tools/net_tcp6_retransmit_device.mk \
  HEPTA_COMPILER=/absolute/path/to/core-compiler/native-compiler \
  HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/path/to/kernel-rf-compiler \
  QEMU=/absolute/path/to/qemu-launcher \
  QEMU_BINARY=/absolute/path/to/qemu-system-x86_64 \
  test-net-tcp6-retransmit-device
```

The target uses a new build directory each time and copies its two final reports to `build/net-tcp6-retransmit-device-report.json` and `build/net-tcp6-retransmit-clock-retry-report.json`. The standalone `test-net-tcp6-retransmit-clock-retry` target runs only the six real rearm controls. Direct scripts also accept one board or selected probe mode for failure diagnosis.

Every subject is compiled twice with an empty `PATH` and must produce identical native ELF bytes. The actual loaded text is bound byte for byte into both the ELF64 and Multiboot ELF32 images. No C or assembly implementation of TCP packet generation, timer state transitions or retransmission policy is linked as a fallback. The two harnesses freeze their local Python, HIA, assembly, documentation and build inputs, store source snapshots, identify execution binaries, and verify that those identities did not change during their campaigns.

Published receipts and original binaries/logs live under `validation/native-tcp6-retransmit-device-20261207/`. The independent review decodes raw wire, clock, descriptor, timer and terminal evidence without calling the timer reference model. The qualified final runs and the earlier unqualified rearm failure are separately identified in custody metadata.

## Remaining boundary

This is one bounded passive connection, one outstanding transmitted interval, a finite 512-epoch clock record reservation, and fixed bounded packet storage. Host qualification covers the timer's larger epoch arithmetic, backoff ceiling and generation/clock overflow refusals; this short hardware run does not wait through a 60-second RTO. RTT estimation, congestion control, concurrent connections, persistent/zero-window recovery, arbitrary reordering, Linux counterpart loss qualification, production NIC INTx-plus-timer composition and the guest socket ABI remain separate work. The whole-kernel Linux acceptance gate remains **HOLD**.
