# Actual PIT and e1000 TCP6 retransmission qualification

The final Make campaign passes sixteen PC/Q35 cases: four positive transport
runs, six normally completed compiled-defect runs and six actual PIT rearm
controls. Transport evidence includes 764 real PIT IRQs, 38 actual TX DD
observations and 679 timer calls. The original submission generation and
UNA/NXT are saved before DMA and joined to the completed descriptor and timer
receipt. Native HIA determines deadlines and generates retransmission bytes.

`device-report.json` and `clock-retry-report.json` identify the complete raw
reports in `device-originals.tar.xz`. Each complete campaign freezes 93 inputs
and its execution tools. The archive contains 712 original files plus
`MANIFEST.json`, including every source snapshot, object, image, wire record,
CPU trace, timer/clock/DD observation, compiled control and original log.
`device-custody.json` binds the complete archive and manifest hashes.

`independent-review.py` and `independent-review.json` decode the original wire,
descriptor, clock, saved ticket and terminal frames without calling the timer
Python model. They independently check the conservative epoch bounds and the
clock controls' unchanged count admission and bounded retry flow. This review
adds no guest execution credit.

The failed original strict rearm remains under
`unqualified/original-rearm-failure` in the archive, with
`prior-rearm-failure.json` describing its exact native refusal. It reached the
85th IRQ attempt after publishing only 84 epochs. The old helper did not retain
the refused count; no invented count is attributed to that failure.

The new helper permits at most eight attempts and only retries an active window
with IRQ0 not pending. Real late-count, eight-attempt exhaustion and expired/
pending controls require the observed device conditions. No retry publishes
an epoch, and a timeout never supplies PASS evidence.

The module document preserves the exact `-f` invocation used for original
qualification. After the main include, use the direct entry:

```sh
make test-net-tcp6-retransmit-device \
  HEPTA_COMPILER=/absolute/core/native-compiler \
  HEPTA_KERNEL_RF_COMPILER_DIR=/absolute/kernel-rf-compiler \
  QEMU=/absolute/qemu-launcher QEMU_BINARY=/absolute/qemu-system-x86_64
```

`integration-review.json` and `main-make-expansion.txt` record root's independent
archive/input readback and main Make/workflow integration. The unchanged
qualified runtime sources are not awarded extra execution credit for a Make
expansion or workflow submission. Remote CI remains a separate observation.

The external raw peer receives original frames and deliberately withholds ACKs.
This qualifies controlled receiver discard/ACK suppression, not physical-link
loss or a Linux counterpart. NIC completion is polling and RX is serialized
while awaiting DD. NIC INTx-plus-timer composition, real delayed-DD/ACK races,
general transport, guest sockets and full Linux acceptance remain open.
