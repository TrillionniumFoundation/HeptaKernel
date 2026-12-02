# Native software egress consumption and terminal generation capacity (HOLD)

Exact parent #407 736157fd3a7ddb02f8af4a83dbcec67de392885c.
Both original parent runs 46825618938 and 46825659263 passed.
The raw ZIPs 15578615030 and 15578008922 were downloaded, verified
against their SHA256 metadata, checked for CRC and compared entry by
entry (24 entries, identical except commit.txt). Both reports match
the parent desktop report; original logs independently show success.

The actual parent native export accepted a transfer at generation
UINT64_MAX-1, leaving an occupied software egress slot at UINT64_MAX.
There was no remaining generation for its eventual consumption.
The new reserved variant retains the entire parent unit except its
export name and an additional admission predicate. Both slot length
words must be zero or 61..65575. Given R=UINT64_MAX-g and E the busy
egress indicator, stage requires R>=2+E, cancel R>=1+E and transfer
requires R>=2 with a vacant egress slot (the original busy rejection
is retained). This preserves at least one terminal transition per
occupied slot after every admitted operation. A pending reservation
may still be canceled at the final generation if no egress is busy.

The new native consumer takes three disjoint stable exclusively owned
buffers: read-only nine-byte ticket, mutable 69-byte state followed
by caller destination bytes, and exact 131158-byte two-slot queue.
The ticket must exactly match state bytes 60..68 and the live expected
generation and operation 3. The destination capacity is 0..65575
bytes; it must fit the whole occupied egress packet (61..65575).
The first slot's length must be legal. Consumption with a pending
packet requires two available generations; otherwise one suffices.
Before any stores, all admission checks must pass. The actual
egress packet is copied to the independent nonoverlapping destination
region, its occupied length cleared and generation advanced exactly
once; old egress backing bytes, pending bytes, reserved sequence
cursor, all other state and destination suffix remain unchanged.
The consumer trusts the packet previously admitted to the exclusive
queue by the reserved variant. It neither accepts a network ACK nor
sends to a device. No NIC, DMA ownership, retransmission, concurrent
transaction, durable generation lifetime or socket ABI is claimed.
The state prefix can be presented directly as the 69-byte view to
the reserved producer; the destination is not a separate raw pointer.

The original subject and its entire test remain unchanged. The first
consumer experiment with three mutable buffers exited native compile
2; that failed source and empty object remain in the isolated desktop
directory. The corrected readbuf/mutbuf/mutbuf ABI compiled; two
identical reports subsequently exercised 168 stage, 13 cancel, 160
transfer, 98 take, 112 refusal observations; 38 protected-page probes
and 10 separate compiled mutation controls. Actual parent terminal
stranding is reproduced, not inferred solely from its oracle. Native
two-empty-PATH objects match and linked text matches object text.
The maximum packet is copied in full and preserved in the caller
destination. Both orders of terminal cancellation/consumption are tested.

Locked compiler SHA256:
87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54.
Reserved source/object/text:
59d8919f8c62105cc1bd03e55e022dc09b9dc6c3783b85774e49a5431466cacb /
f2501f630b979afcae4b16c3bf59605a19cbfb8d96672383bbe3353c52c7f214 /
05c1ce1d2d468d36af4734258ffccca63107582d64decff43ba4c6b96f83d6ca.
Take source/object/text:
923a156404a7db54f9a8b21f72c30c8f6b7b4da3373147abe60916b46ad2df96 /
be87cfc19d84a99666ef854ad94b3381203cc56e6172589e219c96d789b1c051 /
f39f7f07f05900f0aaef4cf36741ccdbe49110e170684739255afa6cf45cad4a.

Independent exact candidate CI and artifact custody pending.
Original 17 HOLD gates, 422 syscall obligations, production locks,
3s/5s/60s budgets and historical failures remain unchanged.
