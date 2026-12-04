# Native incoming IPv6 TCP ACK window decode (HOLD)

The exact predecessor is 0c5468a1ad5c1bb1a7ba60144b0fdde4cd6d6db5.
This new HIA subject uses the existing pure ACK parser, receive sequence gate,
reverse sender tuple and software-delivery frontier admission unchanged.
The 121-byte input snapshot contains exactly the 73-byte sender prefix and
48-byte initialized transcript record; the separate receiver snapshot is
8 bytes. The packet tuple must match exactly one transcript orientation.
The source endpoint's negotiated scale is selected, not the local receiver's
scale. Disabled negotiation requires both scales zero. The native result is
the network-order 16-bit advertised window shifted by that scale; all three
buffers remain unchanged. The invalid sentinel is 0xffffffff, outside the
maximum 65535 << 14. The first export is f0.

Actual native SYN record initialization and the previous outgoing ACK
serializer feed this new incoming decoder in both directions. Independent
integer comparison, read-only guard pages and compiled mutants test
direction, record metadata, exact tuple and delivery frontier. Initial
source compile refused duplicate SSA identifiers; renaming new SSA values
fixed it without changing the inherited parser. Initial flag-mutant
control was masked by the independent disabled-negotiation check; a
zero-scale invalid-flag probe isolates that guard while retaining the
ordinary invalid nonzero-scale probe.

This is a stable caller-owned read-only component, not a live connection
record, sender-window publication, RFC window-update ordering (SND.WL1/WL2),
retransmission, congestion, NIC ingress, or concurrent transaction.
Full Linux acceptance, original historical failures and all prior gates
remain HOLD; the production compiler pin is unchanged.
