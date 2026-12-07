# Real pinned Linux TCP peer: work in progress

The authorized experiment uses two owned local QEMU guests connected through
ordinary AF_UNIX socketpair Ethernet streams. A separately built Linux 7.3.4
reference at commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d will run a real
userspace AF_INET6 TCP socket against unchanged native HIA endpoint code.

No host AF_NETLINK, AF_PACKET, TAP, elevated permissions, compiler-profile
change, or raw privilege-entry change is part of this experiment. No results
are claimed yet. Both directions of original wire traffic, Linux syscall
results, native owner state, descriptor completion/release, and both VM exits
will be retained. Timeouts and protocol/INTx failures will remain failures.

The reference socket ABI is Linux userspace, not a Hepta guest socket syscall
ABI. Hepta remains one bounded connection, 512-byte queue/MSS, no automatic
retransmission, and no WS/TS/SACK negotiation. The existing INTx qualification
serializes external inputs and rejects combined RX/TX causes; any natural
Linux concurrency blocker will be recorded without peer-side throttling.

Planned artifacts: independent static Linux init C source, network mini config,
test-only dynamic-close polling fixture, runner, original streams, source and
executable identities, report and compact original archive. Full Linux
acceptance remains HOLD.
