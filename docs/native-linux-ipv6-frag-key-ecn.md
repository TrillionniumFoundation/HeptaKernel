# Native Linux IPv6 fragment compare key and ECN diagnostic

Pinned Linux v7.3.4 commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Actual original C `fq_find`, full `__ipv6_addr_type`/scope helper and `ipv6_addr_type` wrapper, IPv6 DS-field and `ip6_frag_ecn` helpers, exact `ip_frag_ecn_table[16]`, original key layout, address/mask/user constants are extracted from original SHA256/Git-blob-locked sources (source lock in the test). `inet_frag_find` fixture **captures the exact original compare key and returns NULL**; no lookup, allocation, hashing or real frag queue. Original ECN aggregate OR and table resolution only, no actual packet writes.

ABI exact 43-byte read-only input: 16-byte source, 16-byte destination in wire order, four raw identification bytes in wire order, LE iif u32 (synthetic signed-int bit pattern), first two IPv6 header bytes, previous low-four-bit ECN aggregate. Reply capacity≥52; invalid previous mask>15/ABI −EINVAL, no writes. Valid call returns 0 and writes:
- bytes0..43 exact original `frag_v6_compare_key` x86-64 layout: src16,dst16, user LE32=0 (original IP6_DEFRAG_LOCAL_DELIVER enum), identification wire bytes4, iif LE32. Preserve iif only when actual destination type has MULTICAST or LINKLOCAL; otherwise zero, including loopback and mapped/global. No namespace/hash/session claims.
- bytes44..47 full original `__ipv6_addr_type` LE32 including scope.
- byte48 ECN contribution mask (original DS-field ECN at second header byte bits5..4, one-hot 1<<code); byte49 new aggregate prev OR contribution; byte50 original table result for aggregate; byte51 original table result for prior mask. Explicit prior mask output tests all 16 including zero. 0xff table indicates would-drop result, 0 or CE3 otherwise; actual drop/reassembly not performed. Input/state/tail output unchanged.

Actual original C key layout static asserts offsets and exact bytes. Scope-local/multicast flags and all special ::/loopback/compatible/mapped/ULA/linklocal/sitelocal/global classifications preserved. Negative iif bit-patterns tested as synthetic fixture even though live ifindex normally nonnegative. Initial C comparison caught incorrect ECN shift guess, corrected against original actual DS-field bit extraction before qualification (not pushed earlier).

```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_linux_ipv6_frag_key_ecn.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual Dot HIA ELF vs original C: 377,568 vectors; 199,310 preserved nonzero iif observations. ECN aggregate 209,000 drop table entries, 55,187 CE and 113,381 zero; all 16 prior mask and possible ECN bits including all 65,536 header two-byte values, all first 65,536 address prefix pairs, multicast scopes/flags and special address classes, signed iif extremes and full address/id bytes. 99 ABI guards, six actual compiled semantic mutations detected (iif scope, mapped/link-local address cases, ECN invalid combination, CE condition, ECN bit position).

- HIA source SHA256 `28b8bf95954b37af7203eafea515624438528737973ff54802327ba2cdf9d2b6`
- Original extracted C fixture SHA256 `0545bec2c4613eb2fb2cc7f1a4e90cab32324f05974cdb2c5fa37685ff537811`
- Native ELF SHA256 `81583eef55e2b865f5f4274f2cd4aef340459ddad4b0fdaaf5683ecffc82fde1`
- Native text SHA256 `28e725ab2c7059a940b32f3361459eb559bc513019bbfc0dfbf63e527b7f96c4`

Pure compare-key/ECN diagnostics; actual skb, queue hash/lookup, namespace, drop, reassembly, eBPF, ICMP response, route and TX not implemented or claimed.
