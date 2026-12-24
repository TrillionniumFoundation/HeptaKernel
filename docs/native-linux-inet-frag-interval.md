# Native Linux inet_frag_queue_insert bounded interval diagnostic

Pinned Linux v7.3.4 commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Original shared IPv4/IPv6 insertion function `inet_frag_queue_insert` in `net/ipv4/inet_fragment.c` Git blob `c18da91c1f031ee0b97f9e072837d053380da2f2`, SHA256 `115932ebbd305388520a025c7ab9390bc42babc3e035742299d2960c05c2deb0`; `include/net/inet_frag.h` original error constants blob `b02d2472b003ec6e7b8e391d56115e8f0578ca61`, SHA256 `30e345549c7c4741151c0f3512f814f58de5d7056e85360ec4cbffed76424b5d`.

Pure bounded classification of original insertion logic. Compile **entire original C function** in a local fixture: sorted disjoint fragment runs represented as bounded RB search nodes, three tree shapes (balanced, ascending, descending; descending also models a tail skb that is only terminal part of final run), synthetic secpath-equal boolean, actual original length/end comparisons. Stub callbacks record GSO reset, CT reset, fragcb_clear and create/append/interior insertion request. No real kernel RB insertion, allocator, secpath/eBPF/netfilter interaction or queue/reassembly. Original link is only a local pointer assignment to fixture tree. Independent sorted interval model must agree with actual original function in all three tree shapes.

Input ABI exact 10+8*count bytes: count u8 (0..16), secpath-equal u8 (0/1), candidate offset/end LE u32, then count sorted [start,end) runs each LE u32. All nonempty intervals in [0,65535], prior runs ordered and non-overlapping, adjacent allowed (not automatically merged). Invalid ABI/geometry -EINVAL leaves output unchanged; output capacity≥9. Return original IPFRAG_OK0, DUP1, OVERLAP2, MIXED_SECPATH3. Reply first9: GSO-reset request, NF-reset request, insertion type (0 none,1 initial create,2 tail append,3 tail new run,4 interior insertion), fragcb_clear request, post-fixture offset u32 LE (0xffffffff sentinel on refusal), reserved zero. Inputs/state/rest of output unchanged.

Original distinctions: nonempty queue secpath mismatch returns before GSO reset. Otherwise GSO reset precedes duplicate/overlap checks. Candidate end beyond last fragment end: overlap if offset earlier than tail end, append iff exactly adjoining, otherwise new tail run. Otherwise actual RB search; completely inside one existing run => DUP; partial overlap or spanning distinct adjacent runs => OVERLAP; disjoint interval => interior insertion. Successful insertion writes candidate offset and requests NF reset only when offset nonzero. This is a request classification, not actual fragmentation queue state or Linux pre-insertion payload acceptance.

```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_linux_inet_frag_interval.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual Dot HIA native vs original C and independent interval model: 161,414 vectors, **484,242 actual C original calls** across three tree shapes. 29,834 OK (7,081 first, 617 tail append, 19,162 tail new, 2,974 interior), 12,758 DUP, 41,763 OVERLAP, 77,059 MIXED_SECPATH; 32 ABI guards including malformed run count/geometry, adjacent/overlap, u32/65535 boundary. All six compiled semantic mutants detected (secpath mismatch precedence, tail end equality, adjacent disjointness, contained duplicate strictness, tail append action and NF reset).

- Native HIA source SHA256 `e0c5801b7ecfe9650983d85d8a4086d6993bb27f84067d802c94f734717bbde3`
- Original extracted C fixture SHA256 `5e16b642bf259ce7db127efd62b093faa5a8c72e1da64f6d57b156195e7f89fd`
- Native ELF SHA256 `ee671c03c95ade232796a1593d4ed734fc96fe503787d9ff5d2d7320f8be2ede`
- Native text SHA256 `bad4292126f37e729f4e39f6935c272270b344a649592bc137732c78327086b8`

No actual inserting or modifying a fragment queue, no reassembly, no GSO/netfilter/eBPF side effects, no TX or production/default-route change.
