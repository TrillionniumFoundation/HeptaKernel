# Actual admitted RX fragment pre-insert scalar diagnostic

This opt-in observer connects [original pinned scalar pre-insert gate](native-linux-ip6-frag-preinsert.md) to real Ethernet/IPv6 frame bytes. It is deliberately diagnostic, not a reconstruction or mutation of any real frag queue. Caller supplies only three independent fixture bytes (prior queue length LE u16 + flags u8) per datagram.

Existing unchanged Ethernet admission provides exact declared IPv6 view. Prior actual native ipv6_find_hdr_datagram is invoked for Fragment target44 with zero outer offset and null optional outputs. New HIA request constructor validates discovered offset, 4-byte alignment, captured full Fragment header, IPv6 version/declared payload extent/nonzero, reads actual fragment flags and IPv6 payload length, and creates the exact scalar11 input combining caller's synthetic queue state. Actual previously qualified native scalar gate emits diagnostic20. Admission/locator/request invalidity -EBADMSG leaves full output unchanged. Input fixture, frame and other output bytes unchanged. No state passed represents a real previous fragment queue. Atomic and incomplete-upper-layer examples are legitimate scalar diagnostic fixtures, even when real Linux ipv6_frag_rcv would bypass/reject before this stage; no claim that all these packets reach production ip6_frag_queue.

Run:
```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_net_ip6_frag_preinsert_inspect.py --core /path/to/qualified/core --kernel /path/to/qualified/kernel --linux-source /path/to/exact/linux --qemu /path/to/qualified/qemu
```

Actual Dot native host: 91056 full-frame comparisons (all 65,536 raw fragment fields distributed across immediate and recognized prior extension header locations, dynamic 4/8-byte alignment, independent synthetic scalar state, complete header extent). Actual original Linux C ipv6_find_hdr and exact scalar prefix comparator: 11903 continue markers, 42005 -ENOENT, 16824 -EINVAL, 20212 problem -1, 112 ABI/request refusals, 7 additional guard checks. Complete diagnostic output, guards and loaded four native subjects' full .text exact.

Actual QEMU10.0.13 pc TCG e1000 RX: 346 actual incoming frames (more than 21 RX ring turns), 35 continue markers, 130 -ENOENT, 64 -EINVAL, 36 problem, 81 ABI/request refusals. Each 20-byte diagnostic record with independent fixture length/flags, actual RX descriptor length/status/content CRC, complete output remainder guard, fixture unchanged, unchanged DMA/MMIO, original RX recycle and double-release refusal. Two real descriptor EOP/error controls refused before diagnostic. Original queue+four native protocol subjects complete text byte-exact in actual guest. Guest exit33 normal and both controls, 0 TX. Deterministic full host/QEMU rerun returned identical statistics and guest/serial hashes.

Actual receipt (machine-readable):
```json
{
  "host": {
    "abi_refused": 112,
    "continue": 11903,
    "einval": 16824,
    "enoent": 42005,
    "guard_cases": 7,
    "host_shared_sha256": "3e921a001c421070642263f7f95121b2eb22e3e432e5a5af7ad6e5d9ef5ce762",
    "native_text_sha256": {
      "eth_admit": "4edbec51c48d911c50b03cf48122c95e6d6b4c166c2b1fd9bf2d1c14f72e3c65",
      "ip6_frag_preinsert_request": "3b1c8ae1042a8a0c50ef934fc5b371304237249861261b5fe5814ab6eb4202e5",
      "ipv6_find_hdr_datagram": "95210cb8e06003e591950cbb082ddae65a1d6622fe1fc70f6378e0ca12f56b0d",
      "linux_ip6_frag_queue_preinsert": "c444ef70dda48f0042298ac9fc65f182b634ec519db2ec2ace4c6bd79b30e34f"
    },
    "problem": 20212,
    "vectors": 91056
  },
  "no_real_queue_or_tx": true,
  "original_extraction_sha256": "995f0ce79af8efda9774b1ec42bfd09c6a5581f07ddab7794dad17eb7343df24",
  "qemu_e1000": {
    "abi_refused": 81,
    "continue": 35,
    "derived_observer_sha256": "77b0ee3daea18f97b80368d35b98aeb45b9cda3ea6381a4623d0ae6d2c6b56ec",
    "descriptor_controls": {
      "NET_SPLIT_BAD_RX_EOP": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "8262b503b3241796a17ac31005af04dc7294c4ac0668453333ebc2a840f82a64",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      },
      "NET_SPLIT_BAD_RX_ERROR": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "b73052f867208abae5ec58f092acea59d96a06442f54ab2583013b1dc104b97a",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      }
    },
    "einval": 64,
    "enoent": 130,
    "exit": 33,
    "frames": 346,
    "image_sha256": "61a5ab81f31e84146ebe3216af6ca693e48b9c54373bb49eb3948691ebd1b791",
    "problem": 36,
    "serial_sha256": "e207bc6b36941f98faf48fb858a0867a8dcb93fef3e9c49064581a91c485b1b3",
    "tx_frames": 0
  },
  "request_source_sha256": "c25af424bb03745cb66006d8cbcd5efc8db88336385b45208d8516d68c49b945"
}
```

No actual fragment queue lookup/insertion/kill/free, overlap detection, reconstruction, ICMP output, forwarding, physical NIC or default route claimed.
