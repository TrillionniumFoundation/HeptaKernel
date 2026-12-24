# Receive-only IPv6 fragment key / ECN diagnostic

This test-only view composes unchanged fixed Ethernet admission, previously qualified native `ipv6_find_hdr` targeting 44, a HIA raw request builder and the exact original-C-qualified key/ECN function. The caller supplies synthetic IIF and prior ECN mask (5 read-only bytes). The builder checks the IPv6 version, nonzero declared payload extent, complete 8-byte Fragment header and offset alignment, valid prior mask, and output capacity before constructing the 43-byte original ABI request. No real hash lookup, fragment queue creation/insertion, state mutation, reassembly, production dispatch or packet transmission is performed. The fixed Ethernet admission accepts only the previously provisioned local unicast address; consequently actual admitted IIF always normalizes to zero. Raw host builder qualification independently covers multicast/link-local and all other first-two-byte address classes, not expanded Ethernet admission.

## Actual executed evidence

- Host: 65,536 raw datagrams with all 16-bit destination prefixes and seeded source/ID bytes; 320 preserve IIF. 91,056 composed frames (90,007 accepted, 1,049 refusal), 54 guard cases; each result compared byte-for-byte with original Linux C. All four executed native .text spans exactly match compiled subjects.
- QEMU e1000: 346 frames with actual descriptor/DMA capture; 254 key outputs, 92 refused, 149 ECN-drop table results, 56 CE, 49 zero; 21 complete RX ring wraps (16 slots), 10 further captures. Observer verifies all 13 words of metadata, CRC, descriptor status, read-only fixture, surrounding guards, recycle and zero TX. EOP and RX error controls stop before normal observation. QEMU exit 33. This is emulated NIC evidence, not a physical NIC or general network-stack qualification.
- Source and native provenance below. The command uses the same locked Linux source and native compilers as prior frag key and QEMU tests.

```json
{
  "fixed_local_unicast_only": true,
  "host": {
    "ecn_ce": 19695,
    "ecn_drop": 53440,
    "ecn_zero": 16872,
    "frames": 91056,
    "guard_cases": 54,
    "host_shared_sha256": "4d54db60cb65a525d564149216fc5909c5172ef8047ebdcecf6601269b61eb47",
    "native_text_sha256": {
      "eth_admit": "4edbec51c48d911c50b03cf48122c95e6d6b4c166c2b1fd9bf2d1c14f72e3c65",
      "ip6_frag_key_ecn_request": "3126be03e28d9387fffb119805907e100b8e95b2e6a2e68ac59f4e0d8946440d",
      "ipv6_find_hdr_datagram": "95210cb8e06003e591950cbb082ddae65a1d6622fe1fc70f6378e0ca12f56b0d",
      "linux_ipv6_frag_key_ecn": "28e725ab2c7059a940b32f3361459eb559bc513019bbfc0dfbf63e527b7f96c4"
    },
    "passed": 90007,
    "raw_iif_preserved": 320,
    "raw_vectors": 65536,
    "refused": 1049
  },
  "no_actual_queue_lookup_or_tx": true,
  "original_extraction_sha256": "0545bec2c4613eb2fb2cc7f1a4e90cab32324f05974cdb2c5fa37685ff537811",
  "qemu_e1000": {
    "derived_observer_sha256": "edbcb5f9af5aa4c72e64b803269be65a4b1b6ebec34ecfbd2d6f1a53f4fbf37c",
    "descriptor_controls": {
      "NET_SPLIT_BAD_RX_EOP": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "04ebde87f8ae415f2c70ac36c6651ada4e9ac8ccb8d90e650122f98ce9473b45",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      },
      "NET_SPLIT_BAD_RX_ERROR": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "a7e45af17a91884b9b39e65239dcf300264fb6a07cfd89dc9a8d8feb12e5878b",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      }
    },
    "ecn_ce": 56,
    "ecn_drop": 149,
    "ecn_zero": 49,
    "exit": 33,
    "frames": 346,
    "image_sha256": "7e4137dd75c263af7ec6fa1a2e73fa1dbadff61b879cc17164ebbdaef42bee21",
    "passed": 254,
    "refused": 92,
    "serial_sha256": "56aacfcd30a8b45c839f20b8a6161b7655bacf2d62d46ab874e1b0e10a038958",
    "tx_frames": 0
  },
  "request_source_sha256": "215d597be1707cd2cd8224783ad694bc689e3767a2d4b2d26be0335ff2cf0c04"
}
```
