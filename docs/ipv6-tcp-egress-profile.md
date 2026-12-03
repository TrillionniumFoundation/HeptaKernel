# Fixed serializer profile at native software delivery (HOLD)

Independent additive candidate based on exact #425
483bef7af7c1c113a622d1b1bcd1fb352c948caf. The local serializer
clears the fixed 60-byte header and sets IPv6 first word 0x60000000,
hop limit 64, fixed ACK-only flags and zero urgent pointer. The
previous native consumer checked the version nibble, length,
protocol, TCP data offset/flags, tuple, credit and TCP checksum.
The checksum does not cover the first IPv6 word or hop limit.

A separate native HIA helper now requires the actual first word,
hop limit and urgent pointer to match that producer profile before
the first delivery mutation. No inherited checks, status,
or generation behavior are removed. This is an internal fixed
producer/consumer contract, not a restriction on legal IPv6 traffic
in general; future routing, QoS and urgent-data support require
different contracts. It does not authenticate payloads.

Actual locked compiler and native serializer/producer: eight
independently rechecksummed noncanonical packets were delivered by
the prior native consumer, including hop limit zero and 255.
The new native consumer refuses all eight without changing any
state or queue byte. Two repeated local reports: 59 admitted,
79 refused, 54 protected-page probes, six compiled mutation controls
(three inherited). Parent report byte-identical to its prior run.
Two empty-PATH builds produce identical native objects; SHA256
source 3c327de5638cc30dc394dd6dee0ee9db58a1ab04faace6202ffea067f785c67f,
object e6048a36ff23d3489ede508451553ac022f246089501fa13b60dd1e2bd083618,
text 447ec2f8c6d07e77b1c9d49b428b6a361f57056231e54bc8e2f4642aa252eb0c.

Only the delivered slot is checked by this independent branch.
The separately developing two-slot revalidation candidate is not
modified or credited here. Exclusive stable disjoint snapshots only;
no concurrent queue authority, NIC/DMA, retransmission, or Linux
closure. Original acceptance gates and production compiler pin remain
unchanged. Independent CI and artifacts are separate obligations.
