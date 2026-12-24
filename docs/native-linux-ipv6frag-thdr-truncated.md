# Native Linux ipv6frag_thdr_truncated diagnostic primitive

Pinned Linux v7.3.4 commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Original `ipv6frag_thdr_truncated` header blob `41d9fc6965f9a0cd5b624b6f400c7f27a538913b`, SHA256 `54ba75359f3db4ce13f1f17b9a18a8dae47b8d4461f205dbc3e36a40e6db6ed8`; exact TCP/UDP/ICMPv6 UAPI header struct definitions and original IP6_OFFSET mask source locked in test. Uses original `ipv6_skip_exthdr` function and same exact linear skb adapter as prior qualification, not a separate reference parser.

Native `f0` request: LE u32 start, u8 original Next Header, then actual bounded linear skb bytes, as previous skip primitive. Read-only 0..65575 packet bytes, nonnegative start≤2147459051 = INT_MAX−12*2048−20, so both original traversal and subsequent largest transport header signed addition defined within this scoped ABI. Invalid ABI -EINVAL, output/input/state untouched. Valid result 1 iff actual original function true, otherwise 0.

Original logic details:
- Local nexthdr copy is used; caller's Next Header remains unchanged.
- `ipv6_skip_exthdr` error or non-first fragment (network order fragment offset mask IP6_OFFSET excluding reserved/M bits) returns **false** immediately. This does not establish validity or safety.
- If not excluded: TCP adds exact original `sizeof(struct tcphdr)`=20, UDP8, ICMPv6 8, other protocols1; returns true iff resulting offset exceeds actual skb length. No added requirement on IPv6 declared payload length, no transport option/UDP length/checksum validity claim.
- Uses exactly shared previously qualified HIA skip_core body. This is a diagnostic helper, not IPv6 reassembly, generic ingress acceptance or route.

Run:
```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_linux_ipv6frag_thdr_truncated.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual Dot x86-64 native: 683,980 original C vectors, 36,696 true/truncated, 647,284 false, eight invalid ABI guards. All 65,536 raw fragment offset/flag values crossed with exact before/at TCP/UDP/ICMP/other minimum header boundaries; all 256 Next Header values, actual skb extent vs varied declared payload, source skip errors, original permissive declared-header skips, signed start limit. Six actual compiled semantic negative controls detected (error/nonfirst combination, fragment mask, TCP/UDP/ICMP/unknown widths, strict extent). Original C wrapper explicitly aborts if caller Next Header changes; native read-only guard remains unchanged.

- HIA source SHA256 `d5167dc3d1cc5ed685bbc51ef0eb1206229d785b55cb7a19b0e0e9b93fffe74a`
- Actual original extracted C SHA256 `53b07f167369f24df0292329cee0909ec0d3a4d7f537d28e69334dc51179a215`
- Native ELF SHA256 `11b66f64bf81703208fa44bc46de398ce45b8b55fced399878faf30e688c1595`
- Native text SHA256 `3f670fadc69287328a2ed78b6832808da249c0aaf760caa5a5a1cfe5caf492a3`

Actual native host primitive only; no default network route, socket, fragment queue/reassembly, or physical NIC qualification.
