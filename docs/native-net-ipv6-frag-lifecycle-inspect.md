# Receive-only composed IPv6 fragment lifecycle projection

This test-only adapter composes 11 prior exact native HIA subjects and seven independent compiled locked original Linux C oracles. Real received bytes first pass the original-adapted receive prefix with actual captured length; atomic, header-error, or admission/location refusal stop before any synthetic queue diagnostic. Continuation means only that original prefix reached the lookup boundary. The prior declared-envelope range/interval classifier then uses a read-only synthetic run roster, and only a scalar success reaches copied post-insert fixture. Actual incoming ECN contribution is taken from existing native key diagnostic (fixed-local unicast only); actual offset, range length, adjusted queue flags and length are taken from prior range output; hypothetical network offset derives from actual declared length and accepted range (as if pulled past Fragment). Prior meat/ECN/max/iif/stamp/refdst etc and roster are synthetic caller state, not a dynamically owned kernel queue or proof of successful insertion. On exact post-insert completion flag/length predicate, the separately qualified reassembly scalar prefix receives the newly projected ECN aggregate and length plus hypothetical prepare result. The post-insert callback return remains independent synthetic input; a continuation in scalar reassembly does not mean successful actual reassembly.

Caller state: 60-byte prior post-insert template, one synthetic prepare-success byte, six-byte prior CB fixture, variable 5..133-byte interval fixture. Output minimum 112 bytes: 20 receive prefix, 32 prior range/interval including stage markers at 50/51 (50=1 post attempted successfully, 50=2 key/post ABI refusal; 51=1 reasm prefix computed), 48 copied post-insert result, 12 reasm prefix result. On earlier refusal subsequent output remains caller's sentinel. The observer allocates isolated scratch, preserves state byte-for-byte, checks descriptor RX CRC/length/status and guards/ownership/recycle. No real queue/modification/lookup/insert/reasm/ICMP/stats/ref-release, no TX/physical network or production route changes.

- 65,558 host frame cases incl all raw fragment flag values, 22,698 hypothetical pending, five reasm-prefix calls (2 continue, one each ECN/OOM/oversize), four key/post ABI refusals plus 11 outer guards. All executed 11 native spans byte-exact; actual parse/metadata compared with seven original C oracles.
- 288 actual e1000 RX frames over 18 full 16-descriptor ring cycles. All 28 metadata words and frame CRC exact on 18 scenarios repeated 16 times. 32 pending projections, 32 reasm-prefix continuations, 16 each ECN incompatibility/OOM/oversize. 16 duplicate/16 overlap/16 mixed secpath, all prior receive/classification refusals including 16 atomic and 32 header rejection, no later writes. Both descriptor controls exit 33, zero TX. Exact rerun reproduced same image and serial SHA.

```json
{
  "host": {
    "guard_cases": 11,
    "host_shared_sha256": "d368d57575eb7eefdb1ab3a247c66da68829aad0a100c6e906477b76c15d6e78",
    "interval_1": 2,
    "interval_2": 1,
    "interval_3": 429,
    "interval_4294967274": 11135,
    "interval_4294967294": 3642,
    "interval_4294967295": 23989,
    "native_text_sha256": {
      "eth_admit": "4edbec51c48d911c50b03cf48122c95e6d6b4c166c2b1fd9bf2d1c14f72e3c65",
      "frag_interval_request": "14a2ce93b50ad74f3983a958b909cde58787ff56d50ab0059a967ac3ae41a75d",
      "ip6_frag_key_ecn_request": "3126be03e28d9387fffb119805907e100b8e95b2e6a2e68ac59f4e0d8946440d",
      "ip6_frag_preinsert_request": "3b1c8ae1042a8a0c50ef934fc5b371304237249861261b5fe5814ab6eb4202e5",
      "ipv6_find_hdr_datagram": "95210cb8e06003e591950cbb082ddae65a1d6622fe1fc70f6378e0ca12f56b0d",
      "linux_inet_frag_interval": "bad4292126f37e729f4e39f6935c272270b344a649592bc137732c78327086b8",
      "linux_ip6_frag_queue_postinsert": "5e6ce7f232b180a732c12bd2de858b9a71ad31b3836935473d7f6308c780975d",
      "linux_ip6_frag_queue_preinsert": "c444ef70dda48f0042298ac9fc65f182b634ec519db2ec2ace4c6bd79b30e34f",
      "linux_ip6_frag_reasm_prefix": "a701a6b8e45082e1c6662b4090d595dd74d959cf823ab49ec000aff517b57a66",
      "linux_ipv6_frag_key_ecn": "28e725ab2c7059a940b32f3361459eb559bc513019bbfc0dfbf63e527b7f96c4",
      "linux_ipv6_frag_rcv_prefix": "f7f872e3fa3020534140914bc374312d180466576cfde02551ba33fe4dc973b8"
    },
    "post_abi_refused": 4,
    "post_pending": 22698,
    "reasm_continue": 2,
    "reasm_ecn": 1,
    "reasm_oom": 1,
    "reasm_oversize": 1,
    "receive_abi_refused": 1,
    "receive_atomic": 5,
    "receive_refused": 3647,
    "vectors": 65558
  },
  "hypothetical_copied_queue_only": true,
  "no_actual_insert_reassembly_or_tx": true,
  "original_extraction_sha256": {
    "find": "4e68a635c7b2c3c19772e90671cd85340231e13647e6ed586764a43e31018afb",
    "interval": "5e16b642bf259ce7db127efd62b093faa5a8c72e1da64f6d57b156195e7f89fd",
    "key": "0545bec2c4613eb2fb2cc7f1a4e90cab32324f05974cdb2c5fa37685ff537811",
    "post": "e9a1413fb25e7483b3f09f121a02a003ca65debcd3810eec5a83e6e54fdac119",
    "pre": "995f0ce79af8efda9774b1ec42bfd09c6a5581f07ddab7794dad17eb7343df24",
    "rcv": "628c3a8714987037604d1198d621168222558aa7235631eabe911d1a8da2648c",
    "reasm": "13ed7a192d23bf177e22bdd3d965f40d4338ac01f55c57ac5f1b457e836fedb9"
  },
  "qemu_e1000": {
    "derived_observer_sha256": "17bfb2e05b559bf6856c5f624a3b1fd96c5a41b497717ac81e903780fcf5ac12",
    "descriptor_controls": {
      "NET_SPLIT_BAD_RX_EOP": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "932dac4e8937e71cf5343f4efd40c34dcf9506797ec242a14307a51619fd942d",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      },
      "NET_SPLIT_BAD_RX_ERROR": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "f77ae3e6c35f15e537038c64aad4eb1293310250c8440d1f3a598a844c13de4e",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      }
    },
    "exit": 33,
    "frames": 288,
    "image_sha256": "c73a267b91e76bcf06b329825e713fc622009a59c76adb0657f31ba815410d7b",
    "interval_1": 16,
    "interval_2": 16,
    "interval_3": 16,
    "interval_4294967274": 32,
    "interval_4294967294": 16,
    "interval_4294967295": 16,
    "post_pending": 32,
    "reasm_continue": 32,
    "reasm_ecn": 16,
    "reasm_oom": 16,
    "reasm_oversize": 16,
    "receive_abi_refused": 16,
    "receive_atomic": 16,
    "receive_refused": 32,
    "serial_sha256": "dc8bb86065a50e2b6f36c573d7910f425647a107c0690b4a50b2a0e28bbcf2cb",
    "tx_frames": 0
  }
}
```
