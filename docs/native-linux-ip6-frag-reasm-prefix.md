# Linux IPv6 reassembly scalar prefix diagnostic

Pinned Linux 7.3.4 original `ip6_frag_reasm` from initial kill request through ECN lookup, prepare result, signed `payload_len` computation and oversize comparison, plus the original failure labels. C observer inserts only records of evaluated ECN/payload locals and stops before any actual header movement. `inet_frag_kill`, `inet_frag_reasm_prepare`, and statistics callbacks are record-only stubs. No real object allocation, kill, queue modification, header relocation, reassembly, ICMP, TX, or production route modification.

Input 10 bytes: aggregate ECN mask u8 (0..15), synthetic prepare-success u8 (0/1), signed i32 network offset and signed i32 queue length (LE). INT_MIN network offset refused because original unary negation would be undefined; full signed i32 queue-length field is tested. Sizes 40/8 and C LP64 unsigned `sizeof` arithmetic then signed i32 assignment are preserved as the low32 of `len-offset-48`; comparison is signed >65535 (negative computed lengths continue in original scalar prefix, no claim realistic queue state). ECN incompatibility takes precedence over prepare and length; prepare failure takes precedence over length. Output 12 bytes: ECN table result, stage (0 continue / 1 incompatible / 2 OOM / 3 oversize), prepare/kill/failure-stat request counts, length computed flag, two zeros, u32 computed bits (all ones before computation). Return 0 is artificial diagnostic continuation only; -1 original failure, -22 ABI refusal. Exact previously qualified ECN table and read32r helper retained.

443,680 original-C/native vectors incl all ECN masks, prepare states, signed boundaries and modulo wrap; 182,898 continue (89,289 negative results), 194,011 incompatible ECN, 32,742 OOM, 34,029 oversize. 26 ABI guards and five compiled mutants rejected.

```json
{
  "compiled_mutants_rejected": [
    0,
    1,
    2,
    3,
    4
  ],
  "continue": 182898,
  "elf_sha256": "23ac094a9e4805f832bae376cec1a5d3677d2efbcf6c603227c9cf41d7e538c4",
  "guards": 26,
  "incompatible_ecn": 194011,
  "negative_continue": 89289,
  "no_actual_prepare_kill_or_reassembly": true,
  "oom": 32742,
  "original_extraction_sha256": "13ed7a192d23bf177e22bdd3d965f40d4338ac01f55c57ac5f1b457e836fedb9",
  "oversize": 34029,
  "source_sha256": "880141ac760c8c86d44ef84852bc55e46f99349b1a8eb6155e9579254e266ade",
  "text_sha256": "a701a6b8e45082e1c6662b4090d595dd74d959cf823ab49ec000aff517b57a66",
  "vectors": 443680
}
```
