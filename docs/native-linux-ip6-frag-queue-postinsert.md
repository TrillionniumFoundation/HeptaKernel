# Original Linux IPv6 post-insert scalar projection

Original locked Linux `ip6_frag_queue` block starting after hypothetical successful `inet_frag_queue_insert`, through actual completion predicate and original `-EINPROGRESS` return. No successful insertion or real queue is implemented or claimed. C executes original scalar writes only to isolated local fixtures; memory, reassembly, destination-drop and orphan callbacks only record requests. Candidate reads inputs and writes diagnostic output, never mutates a real skb/queue/reference, never invokes reassembly/lookup/stats or transmits. Original temporary refdst zero-and-restore is represented as a mock observation of zero only when reassembly callback requested and original raw refdst retained. Drop mock does not perform reference release; its reported raw refdst is not a post-real-drop value.

Input ABI 60 bytes, LE: u32 offset (0..65528, aligned 8), u16 incoming nhoff/prior max_size/prior nhoffset; u8 prior flags/ECN mask (0..15)/ECN contribution (1,2,4,8)/synthetic reasm result (0 -> -1, 1 -> 1)/device-present (0/1)/timestamp type (0..3); signed i32 network offset (INT_MIN refused due original unary negation UB), u32 skb len, i32 prior meat/queue len/prior iif/device iif, u64 stamp bits, u32 truesize, u64 refdst bits. Original signed meat assignment of u32 addition, signed fragsize expression and u16 maximum assignment including truncation, original ECN OR, optional device IIF, stamp/type, memory request, first offset-zero flags/nhoff, exact flags **equal** first|last and meat equal len are preserved. All arbitrary extreme scalar states are fixture tests, not valid real queues. 

Output ABI 48 bytes: i32 meat/len, u16 max/nhoff, u8 flags/ECN/stamp type/reasm request count, i32 IIF, u64 stamp bits, u32 memory request, u64 observed fixture refdst, u8 drop/orphan/zero-at-reasm counts + zero, i32 fragsize. Original pending result -115; completion returns supplied diagnostic reasm result only. Invalid fixture/capacity -22 output untouched.

243,664 original C/native vectors; 190,525 pending, 37,019 mock success/16,120 mock failure requests; 27,052 exact extra-flag equal-size cases correctly remain pending; 111,646 size assignments exercising wrap and 73,393 negative fragsize cases. 118 guards, six actual compiled mutants rejected.

```json
{
  "compiled_mutants_rejected": [
    0,
    1,
    2,
    3,
    4,
    5
  ],
  "elf_sha256": "6e97d0a670dcf5560df539fd390b64e8467f91539ca7fef2cb51e4c8f28e03f2",
  "extra_flag_equal_size_pending": 27052,
  "guards": 118,
  "max_size_wrap": 111646,
  "negative_fragsize": 73393,
  "no_real_insert_reasm_or_ref_release": true,
  "original_extraction_sha256": "e9a1413fb25e7483b3f09f121a02a003ca65debcd3810eec5a83e6e54fdac119",
  "pending": 190525,
  "reasm_mock_fail": 16120,
  "reasm_mock_pass": 37019,
  "source_sha256": "d89b133fe37f8dcf3db9b81d94ccd24a6ed47ae2975d315be1fcc4d3cc538698",
  "text_sha256": "5e6ce7f232b180a732c12bd2de858b9a71ad31b3836935473d7f6308c780975d",
  "vectors": 243664
}
```
