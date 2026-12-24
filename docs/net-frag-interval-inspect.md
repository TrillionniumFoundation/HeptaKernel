# Actual RX fragment pre-insert and run-interval metadata sequence

Opt-in pure diagnostic. Existing [actual frame pre-insert diagnostic](net-ip6-frag-preinsert-inspect.md) supplies original-C-equivalent scalar 20-byte record from admitted Ethernet/IPv6 fragment and synthetic queue length/flags fixture. If the scalar prefix returns continue marker0, a new native HIA request constructor binds that exact offset/end to independent synthetic run roster / secpath match. It verifies pre-insert metadata has no problem/kill/free, nonempty bounded offset/end, exact fixture length/options, then stages the exact request for [original Linux inet_frag_queue_insert interval diagnostic](native-linux-inet-frag-interval.md). Actual old native interval primitive independently verifies sorted nonoverlapping prior run geometry; duplicate/overlap/insertion kind/GSO/NF/CB remain callback **requests recorded as bytes only**. No actual insertion/kill/free, real frag queue, CT/GSO/eBPF effect, reconstruction, ICMP response or TX.

Fixture state: previous length LE u16, previous flags u8, count u8, secpath-equal u8, then count prior runs LE u32 start/end. All synthetic, not live queue. Existing pre-insert error takes precedence over run classification. Actual output: first20 exact scalar record, bytes20..28 interval record only if invoked and valid ABI; byte29 marks 0 pre-insert terminal, 1 interval invoked, 2 request-builder refusal; remaining caller output unchanged. Admission/no fragment/full pull/invalid outer fixture extent leaves output unchanged. Return exact previous scalar error or interval status; retained marker disambiguates -EINVAL. No admission or diagnostic result establishes packet validity in real Linux upstream receive; atomic and other cases deliberately treated as synthetic diagnostics.

Run:
```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_net_frag_interval_inspect.py --core /path/to/qualified/core --kernel /path/to/qualified/kernel --linux-source /path/to/exact/linux --qemu /path/to/qualified/qemu
```

Actual Dot host native: 77648 actual frames, 65,536 full raw fragment fields through recognized IPv6 positions and synthetic ranges, independently compiled original Linux find_hdr, exact ip6_frag_queue scalar prefix and whole inet_frag_queue_insert fixture plus independent interval model. All stage markers/metadata and guard bytes exact across six HIA native machine-code spans. Host both C references and independent model compare callback record, not a synthetic native echo. All result classes covered.

Actual QEMU10.0.13 pc TCG e1000 RX: 252 incoming frames across >15 complete RX ring turns, actual first/tail append/tail create/interior, duplicate, cross-adjacent-run overlap, mixed secpath, prior complete, final conflict, alignment/oversize, missing fragment, invalid builder and invalid roster controls. 72 OK (18 repetitions each of 4 insertion requests), 18 DUP, 18 OVERLAP, 18 mixed, 18 invalid interval ABI, 18 builder refuse, 18 pre-admit/locator refuse, 18 pre-ENOENT, 18 pre-EINVAL, 36 pre-problem. Every exact diagnostic record and unchanged fixture compared to original C, actual DMA length/status/CRC, output guard, original RX release and duplicate refusal. Two actual received descriptor EOP/error controls refuse before diagnostic. Seven real native HIA subjects' .text byte-exact in final guest. Normal and both controls exit33, 0 TX.

Machine-readable actual receipt:
```json
{
  "host": {
    "builder_refused": 4412,
    "dup": 13,
    "guard_cases": 3,
    "host_shared_sha256": "71edee7fd350a4b912c8abb7e55cb53b4e9f9a394b6015b18894bbdf210a6179",
    "interval_abi_refused": 560,
    "mixed": 5178,
    "native_text_sha256": {
      "eth_admit": "4edbec51c48d911c50b03cf48122c95e6d6b4c166c2b1fd9bf2d1c14f72e3c65",
      "frag_interval_request": "14a2ce93b50ad74f3983a958b909cde58787ff56d50ab0059a967ac3ae41a75d",
      "ip6_frag_preinsert_request": "3b1c8ae1042a8a0c50ef934fc5b371304237249861261b5fe5814ab6eb4202e5",
      "ipv6_find_hdr_datagram": "95210cb8e06003e591950cbb082ddae65a1d6622fe1fc70f6378e0ca12f56b0d",
      "linux_inet_frag_interval": "bad4292126f37e729f4e39f6935c272270b344a649592bc137732c78327086b8",
      "linux_ip6_frag_queue_preinsert": "c444ef70dda48f0042298ac9fc65f182b634ec519db2ec2ace4c6bd79b30e34f"
    },
    "ok": 25091,
    "overlap": 9,
    "pre_abi_refused": 8,
    "pre_einval": 5875,
    "pre_enoent": 10707,
    "pre_problem": 25795,
    "vectors": 77648
  },
  "no_real_queue_or_tx": true,
  "original_interval_extraction_sha256": "5e16b642bf259ce7db127efd62b093faa5a8c72e1da64f6d57b156195e7f89fd",
  "qemu_e1000": {
    "builder_refused": 18,
    "derived_observer_sha256": "88e6c0ede2279764a467c1aa85ba087f8866f002bcc01c13fd6dde52b6174890",
    "descriptor_controls": {
      "NET_SPLIT_BAD_RX_EOP": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "c414d52b7f6cfd633faa9b9bf97e8c3c4a41ebcc9366172ded241b7747fa245a",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      },
      "NET_SPLIT_BAD_RX_ERROR": {
        "exit": 33,
        "frames": 1,
        "image_sha256": "fcf7930065a6cfbaf99f82f20ee086e9861623e9a7ca9b3cfd171cca19c482e1",
        "serial_sha256": "bf570f28d5c8884ed12f612499e659724da329f888a3e5a97ec468dfc37b1f5a",
        "tx_frames": 0
      }
    },
    "dup": 18,
    "exit": 33,
    "frames": 252,
    "image_sha256": "afbfa1e636c27a98256c2f21c159cf999b31650f4de65a6c0414b7159d449367",
    "interval_abi_refused": 18,
    "mixed": 18,
    "ok": 72,
    "overlap": 18,
    "pre_abi_refused": 18,
    "pre_einval": 18,
    "pre_enoent": 18,
    "pre_problem": 36,
    "serial_sha256": "511bf9dd6ed1ab0a6cf7540d5d63421d48d7f149d0495d5e67dcf2118213570e",
    "tx_frames": 0
  },
  "request_source_sha256": "2e99337620d331ee70856d782ce0c50f711f7e4320486be1ed09c73a8b51eb52"
}
```

The RB interval classifier uses a bounded valid synthetic set and the pre-insert scalar gate synthetic queue length/flags; cross-stage synthetic fixture does not establish full kernel frag queue state, lifetimes, refs/SMP, timing, reassembly or production routing. No actual queue insertion or network send.
