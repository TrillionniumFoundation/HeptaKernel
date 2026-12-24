# Native Linux IPv6 fragment queue pre-insert scalar stage

Pinned Linux v7.3.4 commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
- Original `net/ipv6/reassembly.c` Git blob `8418ed9423f4bb923d4d06a07aae704d91f94774`, SHA256 `1fd499a387577cb1186707a183519fedb2d65f3a202ef156ba27a3409d7ed4de`.
- Original `include/net/inet_frag.h` Git blob `b02d2472b003ec6e7b8e391d56115e8f0578ca61`, SHA256 `30e345549c7c4741151c0f3512f814f58de5d7056e85360ec4cbffed76424b5d`.
- The five previously locked IPv6 source/header files provide original struct layout, IP6_MF and IPV6_MAXPLEN.

This is the scalar prefix of actual original Linux `ip6_frag_queue`, stopping before pull/trim/insertion. Exact original C contiguous prefix and original discard/error labels are extracted, with offset/end readback instrumentation immediately after the existing assignment. Fixture supplies linear accessible IPv6 and fragment headers, valid C alignment, CHECKSUM_NONE (original checksum-complete branch unused), scalar queue length/flags and prob_offset initially zero. Stub callbacks record **requests** to kill/free (and not actual heap, queue destruction or stats). Unused ECN result in this prefix is not part of claim. Continuation marker 0 means reached original prefix boundary; not a Linux complete-function success return.

ABI input exact 11 bytes: IPv6 payload length LE u16; fragment-header start LE u32; fragment field two network byte-order bytes; previous scalar queue length LE u16; flags u8. Fragment start must be 40..65564 aligned4, giving safe original signed arithmetic. Fixture may test impossible upstream combinations (e.g. zero payload), since it qualifies this prefix only. Output first20: offset LE u32, end LE u32 (signed C bit pattern), post-scalar queue length LE u32, flags u8, kill request u8, free request u8, reserved zero byte, problem pointer LE u32. Complete queue returns -ENOENT before offset/end, represented by deterministic 0xffffffff sentinels, free requested, no kill. Reply too short/invalid input returns separate -EBADMSG, no writes. Input/state and other output bytes unchanged.

Original precise rules:
- offset = ntohs(frag_off)&~7; end = offset + IPv6 payload length − bytes from end of IPv6 base header through fragment header (fragment_pos−32). Original unsigned end >65535 (including negative) requests kill, parameter pointer fragment_pos+2, return -1, without immediate free. Reserved bits not independently rejected here; original MF bit governs final fragment.
- Final fragment conflict when end<existing length or LAST_IN already set with inconsistent end; else sets LAST_IN and length=end. Non-final unaligned end rejects first with pointer4, kill and -1; when extending beyond current known last, discard. On otherwise valid larger nonfinal end updates length. Empty fragment end==offset discarded after scalar updates (exact output flags/length retained).
- Original discard requests kill and free and returns -EINVAL; original complete branch only free and -ENOENT. This is queue prefix range/last-boundary corruption logic, **not** general interval overlap detection; actual `inet_frag_queue_insert`, duplicate/overlap decision, ECN, memory, refs/locking, trim, reconstruction and complete queue semantics remain distinct.

Run:
```
PYTHONDONTWRITEBYTECODE=1 python3 tests/test_linux_ip6_frag_queue_preinsert.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual Dot HIA ELF vs original extracted C: 795,536 differential vectors. 56,819 continuation; 232,699 -ENOENT; 187,417 -EINVAL; 318,601 parameter problem (-1); 506,018 kill requested, 420,116 free requested. All 256 initial flags and 65,536 raw fragment field values, signed-negative/65535/65536 end, alignment, queue length and last conflict, empty-after-update, random and complete precedence, 37 ABI guards. Seven compiled semantic mutations rejected (max, offset mask, complete bit, final conflict, MF alignment, empty, LAST flag).

- HIA source SHA256 `001623529edf1c95484aae3508a215bb1ac3c7fd256f679cf0cde78d1b74c256`
- Original C extracted/instrumented fixture SHA256 `995f0ce79af8efda9774b1ec42bfd09c6a5581f07ddab7794dad17eb7343df24`
- Native ELF SHA256 `a9d576ce20898b78141dc4dc7d68bc382b5cee01516702f1083246c68a295d8e`
- Native .text SHA256 `c444ef70dda48f0042298ac9fc65f182b634ec519db2ec2ace4c6bd79b30e34f`

Pure scalar diagnostic; no production queue modification, fragment insertion/reassembly, ICMP/other network sends, routing, or actual NIC qualification.
