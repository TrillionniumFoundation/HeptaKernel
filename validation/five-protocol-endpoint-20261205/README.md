# Five-protocol native endpoint qualification

These are the original reports and raw device receipts from the frozen sources recorded in `checkpoint.json`. All 88 device executions completed before the transient executor outage; after recovery every frozen input was checked against the retained source, with no mismatch. Each gzip report is the original JSON bytes, and the archive preserves observer/serial receipts.

The suite covers mixed ARP, IPv4 UDP, IPv4 ICMP Echo, IPv6 ICMP Echo and IPv6 Neighbor Discovery, native PCI discovery across seven layouts, a bounded eight-frame RX backlog, and external-peer address learning. IPv4 ARP-to-Echo sends immediately after the real ARP reply. The source and reports retain their limits: full Linux acceptance remains HOLD.
