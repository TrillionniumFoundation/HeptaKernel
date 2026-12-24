# Linux IPv6 Fragment receive prefix diagnostic

Pinned Linux 7.3.4 `ipv6_frag_rcv` prefix and exact `fail_hdr` label are compiled as the original oracle; the only inserted continuation return occurs immediately before IIF lookup/RCU/real queue lookup. The callback fixture is a linear skb with network header at data offset zero; transport header supplied by caller is a u16 offset >=40. The ABI receives actual captured length (40..65575), independent declared IPv6 payload field, and read-only 8-byte fixture `transport offset, cb.flags, cb.nhoff, cb.frag_max_size` (little endian u16). No caller state, queue, stats, ICMP, timer, or packet is actually modified or transmitted. Oracle recording mocks stand in for stats and ICMP; actual locked original `ipv6frag_thdr_truncated` is called for the non-atomic path and the candidate reuses the identical qualified native raw skip traversal.

Result 0 means the original prefix would continue toward lookup (not original full function success); 1 original atomic return; -1 original fail return; -22 ABI refusal without any output. Twenty-byte diagnostic is post-prefix transport offset, flags, nhoff and frag_max_size (u16 each), 3 u8 requested statistics (REASMREQDS, REASMOKS, INHDRERRORS), ICMP code (255 absent), u32 ICMP pointer (all ones absent), u8 truncation call and pull call counts, two zero bytes. Original reserved flag bits are accepted as atomic when OFFSET|MF clear. The original u16 transport and frag_max_size assignment wrap is preserved even for synthetic boundary offsets and lengths; original prefix uses capture length for pull rather than declared IPv6 payload length. This fixture does not claim real queue or general fragmented skb behavior, nor any physical network/production dispatch.

747,716 original C/native vectors: all 65,536 raw fragment flag fields against eight terminal protocol thresholds; all 65,536 CB flags against three fragment states; prior-flag, zero payload, short pull, offset wrap, payload-length wrap, incomplete headers, seeded recognized extension chains. 454 original reserved-bit atomic acceptances, 32 guard cases, five independently compiled mutants rejected.

```json
{
  "atomic": 33380,
  "atomic_reserved_accepted": 454,
  "compiled_mutants_rejected": [
    0,
    1,
    2,
    3,
    4
  ],
  "continue": 567172,
  "elf_sha256": "a70f29bc9f63206c66f9f035a63c61108d03c22f8a72e55ab5062222cd938f46",
  "guards": 32,
  "no_real_icmp_or_queue": true,
  "original_extraction_sha256": "628c3a8714987037604d1198d621168222558aa7235631eabe911d1a8da2648c",
  "prior_fragmented": 111838,
  "short_pull": 2010,
  "source_sha256": "ac8e0c7bc1c84303c738b17d02b8a4daec266841fb60c193bdff7b014b1a2195",
  "text_sha256": "f7f872e3fa3020534140914bc374312d180466576cfde02551ba33fe4dc973b8",
  "truncated": 32896,
  "vectors": 747716,
  "zero_payload": 420
}
```
