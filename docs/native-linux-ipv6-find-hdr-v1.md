# Native Linux ipv6_find_hdr candidate v1

Pinned Linux v7.3.4 at `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. Original function `ipv6_find_hdr` in `net/ipv6/exthdrs_core.c` is distinct from `ipv6_skip_exthdr`. Test extracts original C, original IPv6 and routing structures, IP6_FH flags, original header-pointer and classification functions from five exact Git-blob/SHA256-pinned files. The sole skb adapter is a linear view, outer network offset zero. Existing default network path is unchanged.

ABI `f0(request,request_len,reply,reply_len,state,state_len)`:
request little-endian u32 initial offset, i32 target, i32 flags, u8 options (bit0 non-null fragoff, bit1 non-null flags), then the linear skb bytes. Input length 40..65575, initial offset ≤INT_MAX-40, options 0..3, output capacity ≥10; malformed ABI returns 0xffffffea (-EINVAL) and writes nothing. Valid-call reply first 10 bytes: offset LE u32, fragoff host-order LE u16 (0xa5a5 deterministic sentinel if pointer NULL), flags LE i32 (input unchanged if pointer NULL). Return is original protocol number or exact original -ENOENT / -EBADMSG bit pattern; other output bytes/input/state unchanged. Offset output remains original on errors and non-first negative-target early-return.

Original Linux distinctions kept:
- Outer IPv6 header is assumed accessible and no outer version rejection is added for offset zero; nonzero inner offset requires accessible complete 40-byte header and version 6.
- Final/unknown/ESP or No Next Header is considered before extension count; target<0 accepts it; other target requires exact equality. The original source cap of 12 recognized headers remains.
- Routing header consumes at least four accessible bytes before honoring SKIP_RH flag + segments_left==0 by clearing found. AH with non-null incoming AUTH flag and negative target stops at AH; the original implementation does not itself set AUTH despite comment wording.
- Fragment sets FRAG output flag before fragment-field access, including later -EBADMSG error. The offset value is masked by ~0x7 in host order. A non-first fragment with terminal next protocol and negative target returns that protocol without updating offset; when specifically found it returns the Fragment header position and fragment offset. Otherwise -ENOENT without committing frag offset. NULL output semantics independently exercised.
- When found, original returns header position without requiring its full declared length. When skipping, full extent of header must remain within skb; this differs from the earlier skip_exthdr helper's permissive last-header behavior. The helper uses skb extent, not IPv6 declared payload size. No semantic options validation, route, or reassembly claim.

Run:
```
python3 tests/test_linux_ipv6_find_hdr.py --compiler /path/to/qualified/core --linux-source /path/to/exact/linux
```

Actual Dot x86-64 native differential against extracted original C: 614829 vectors, 380150 nonnegative protocol results, 146989 -ENOENT, 87690 -EBADMSG, 196934 nonzero returned fragment offsets, 68 invalid ABI guards. All 65536 raw fragment field values, four nullable-output pointer patterns, 256 initial protocols and signed target extremes, inner offsets/version/length, extension length bounds, routing skip, AH flag, 12/13 chains and mixed seeded cases. Six actual compiled semantic mutants independently rejected (limit, skip extent, route flag, fragment flag timing, non-first early-return, AH flag).

- HIA source SHA256 `74363bd4435cdd8b2e573e01c961bee8106539e69f257a53fd63ce9b270bf12a`
- Original extracted C SHA256 `4e68a635c7b2c3c19772e90671cd85340231e13647e6ed586764a43e31018afb`
- HIA ELF object SHA256 `a2d78bac306708058ddc1dc1c8be229eba356ebb64f907945c4684d43e1886eb`
- Native .text SHA256 `8762913ce8fc88a8464ce73daee6492205d41d3e50f9079712281da608cf59eb`

Actual linked machine-code host qualification only; QEMU/native packet entry integration of this separate helper, nonlinear skb, physical NIC and default route remain open.
