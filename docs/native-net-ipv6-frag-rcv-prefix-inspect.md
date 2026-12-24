# Actual receive-view fragment prefix qualification

Test-only adapter: unchanged fixed-local Ethernet admission determines declared envelope, the previous exact original-C-qualified native `ipv6_find_hdr` locates target 44 inside that envelope, then `linux_ipv6_frag_rcv_prefix` receives the actual captured datagram bytes including Ethernet padding with the located transport offset and explicitly synthetic read-only CB flags/nhoff/frag_max_size. No Fragment location or admission failure gives ABI refusal with output unchanged. Because fixed admission requires payload length >=8, zero payload cannot reach this composed prefix; the original raw fixture separately qualified that rejection. Real network-header traversal and caller CB state are not claimed. No real ICMP, statistics writes, queue operations, reassembly, route/production mutation, TX, or physical NIC qualification.

Host: 91,770 frames, 7,207 atomic, 70,350 continue, 13,071 prior-fragmented, 10 short pull, 862 truncated, 270 admission/location refusal, all compared byte-for-byte to independently compiled locked original Linux C; seven cap/control guards. Exact native text spans loaded and executed. 15 frames differ if the diagnostic capture is replaced by a trimmed declared skb; this is explicit evidence of the adapter scope, not production Linux skb behavior.

QEMU e1000: 714 actual DMA RX frames, 44 complete rings (16 slots) plus 10 frames, 202 atomic, 228 continue, 79 prior-fragmented, 6 short pull, 37 truncated, 162 refused, 15 capture-vs-trim differences; all five metadata dwords, descriptor status, frame CRC, fixture read-only checks, guards/recycle verified. Both descriptor controls exited 33; zero TX throughout. This is local emulation and original C differential only.

```json
{
  "actual_capture_not_trimmed_skb": true,
  "host": {
    "atomic": 7207,
    "capture_vs_trimmed": 15,
    "continue": 70350,
    "guard_cases": 7,
    "host_shared_sha256": "96f1c9a8c304cc782df0d9180b10971e2d0382b87efb9e835c714dcc4c951536",
    "native_text_sha256": {
      "eth_admit": "4edbec51c48d911c50b03cf48122c95e6d6b4c166c2b1fd9bf2d1c14f72e3c65",
      "ipv6_find_hdr_datagram": "95210cb8e06003e591950cbb082ddae65a1d6622fe1fc70f6378e0ca12f56b0d",
      "linux_ipv6_frag_rcv_prefix": "f7f872e3fa3020534140914bc374312d180466576cfde02551ba33fe4dc973b8"
    },
    "prior_fragmented": 13071,
    "refused": 270,
    "short_pull": 10,
    "truncated": 862,
    "zero_payload": 0
  },
  "no_real_icmp_or_queue": true,
  "original_extraction_sha256": "628c3a8714987037604d1198d621168222558aa7235631eabe911d1a8da2648c",
  "qemu_e1000": {
    "atomic": 202,
    "capture_vs_trimmed": 15,
    "continue": 228,
    "derived_observer_sha256": "e1e1fa1253a263f159f25f5200cc2519a2a6e08dc5f84604d178e1b1ac9aaa16",
    "descriptor_controls": {
      "NET_SPLIT_BAD_RX_EOP": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "d6045f25e2fa52b3cb8a4134b4ff6c1caa4929d4a355eb72cea8fda216b64ea7",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      },
      "NET_SPLIT_BAD_RX_ERROR": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "932327dfbe9a55eaf06b7b13e962b38c338852ababb8ffb6f124de39c81bc2af",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      }
    },
    "exit": 33,
    "frames": 714,
    "image_sha256": "3437da523e89fd076cd82c095bb97d85c8982b7701225402b133ecf94ca9c84c",
    "prior_fragmented": 79,
    "refused": 162,
    "serial_sha256": "86244da0fd759562bafc9b412fd83efb32efb6619cb59740b82341e0fe0fa516",
    "short_pull": 6,
    "truncated": 37,
    "tx_frames": 0,
    "zero_payload": 0
  }
}
```
