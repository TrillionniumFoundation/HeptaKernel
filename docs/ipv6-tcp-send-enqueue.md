# Bounded native IPv6 TCP single-slot transmit staging (HOLD)

Parent #403 exact 6d45fe0c6992e0bf0ec6e4f66115520144cd0d46.
The entire parent translation unit body is unchanged.

Three stable, mapped, disjoint, exclusively caller-owned buffers: read-only
wire (61..65575 bytes), mutable 52-byte reservation state (36-byte
source/destination/port tuple; big-endian UNA, reserved next sequence,
already-scaled peer window, MSS), and mutable slot (big-endian u32 length,
then room for one entire wire packet; total <=65579 bytes). Zero length
means empty. The caller must provide connection authority and a coherent
receive-side ACK/window snapshot when constructing the wire. This entry
does not authenticate or update the receive ACK field.

Native HIA validates the exact extent, inherited IPv6 TCP checksum/option
parser, exact no-option ACK-only data header, nonzero unicast endpoints and
ports, all 36 endpoint bytes, empty slot, exact current reserved sequence,
modular flight < 2^31, bounded peer window/MSS, widened flight+payload
and payload <= MSS. All checks precede any store. Success copies the
actual wire into the slot, advances only the reservation cursor modulo
2^32, and publishes the nonzero packet length. Refusal leaves both buffers
unchanged. The positive and negative observations are native ELF calls
against an independent byte/sequence oracle.

The reservation cursor is deliberately NOT proof of actual TCP SND.NXT
transmission. Do not use it as the upper ACK acceptance bound until the
real device/transmission lifecycle establishes the corresponding send
state. Neither a driver DMA ring nor atomic concurrent publication is
implemented. Four-byte stores are not multiword atomic; an externally
serialized, exclusively owned staging slot is the scope. Driver handoff,
failed-send compensation, retransmission retention, congestion control,
pacing, socket I/O, real NIC transmission and general Linux ABI remain
open. Test-driven clearing of the slot is not native dequeue or device
completion.

Locked compiler: 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Two identical final local reports: 182 accepted, 2150 refused, 50 actual
protected-page probes, 11 separately compiled mutants detected. Actual
native serializer output is copied and verified in its entirety; sequence
wrap fffffffe -> 3, stale replay and busy slot refusal, exact max packet
65575 and payload 65515, unchanged suffix/state on refusal. Endpoint
mismatch, matching invalid endpoints, flags/options, checksum, short
extent, modular window/MSS controls. Empty-PATH objects identical.

Source/object/text SHA256:
201077a1c370f28f32b57a97caf646764f5a04772e84a9fa90a4d2606ef2929d /
c95c5078d1c1c0a0dd9510d9b5a51fdec5831aad86025fbdcc165e441241a6ae /
2753ac9201851a2c732f855f5bb1ac2a1789039badaaa57ae765d8e2976f2768.

Parent #403 raw independent push 46795125425 and PR 46795145973 ZIPs
15564381665 and 15563842296 verified against API SHA256
cf4ca9286e76fc592ee850137aa77f08b39905733365cfa3d750000a1bf7a27f /
5dd0796f6f2c6ab81bf02c30acaeb74e49c462212f1ac197e9c2cbfb62948ae9,
CRC and all 19 entries (only commit.txt differs); both reports match local.

Initial source failed native compile exit 2; per-block SSA names were
made unique, original rejected source retained locally. Initial mutant
test masked stale sequence by an independently invalid window; the
negative was isolated with sufficient window, without weakening the
original admission oracle. Original rejected test retained locally.
All 17 original HOLD gates, 422 syscall obligations, historical failures,
production locks and original 3s/5s/60s budgets remain unchanged. Exact
independent CI and artifact verification remain pending.
