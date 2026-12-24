# Native Linux IPv6 extension-header traversal Candidate v1

Base HeptaKernel: `7a1aaeeeb704f906d7c55b6597d9bf52e178eb92`. The independent HIA candidate implements the observable Linux v7.3.4 `ipv6_skip_exthdr()` behavior of pinned source commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` (net/ipv6/exthdrs_core.c). This is **not** an IPv6 validation, forwarding, or reassembly implementation, nor adoption in the default NIC route.

## ABI and behavior

Native `f0(request,request_len,reply,reply_len,state,state_len)` uses a borrowed input containing 4 little-endian start-offset bytes, one initial next-header byte, then the exact linear skb view. Return u32 is Linux int result (two's complement `0xffffffff` for -1); reply first three bytes are final next-header and two fragment-offset **network-order bytes**. All other output and inputs unchanged. The distinct invalid-ABI result `0xfffffffe` leaves reply unchanged.

Scope: skb view length 0..65575 bytes; start 0..2147459071 (INT_MAX minus 12*2048, avoiding signed C addition UB); reply capacity >=3. This is a deliberate bounded transport subset, not all skb layouts. The Linux source's `IP6_MAX_EXT_HDRS_CNT` is 12; that cap is **not** invented by HIA. No Next Header refuses before consuming bytes. An unknown/ESP/non-extension protocol returns current start without reading. HBH/routing/destination uses (hdrlen+1)*8; AH uses (hdrlen+2)*4; the Fragment offset field requires four available bytes, non-first fragments remain unskipped, first fragments skip eight. A recognized last header can return beyond the packet if only its first bytes are available and its next protocol is non-extension; this is intentional original behavior, not validation. If later traversal refuses, original next-header value remains unchanged and the most recently read fragment field is still returned. Packet base header, extension ordering/option semantic validation, and non-linear skb copying are separate concerns.

## Locked original C and actual native test

Run:

```
python3 tests/test_linux_ipv6_skip_exthdr.py --linux-source /path/to/linux-7.3.4-exact-source --compiler /path/to/native-compiler-rebuilt-2
```

The test requires SHA-256 and Git blob identity for five source files; it extracts the **original functions** as well as the original skb_header_pointer routines and macro/structure definitions. The only shim is a linear sk_buff plus bounded skb_copy_bits behavior and callable scalar wrapper; no separately reimplemented parser is used. Native ELF is produced by the locked Hepta Core compiler, has no unresolved symbols, and linked shared-image .text must be byte-identical to ELF object .text. Host differential checks input, output, state guards and exact Linux return/fragment/next-header. Six compiled semantic negative controls are rejected, not syntactic failures.

Actual Dot x86-64 result (source commit pinned; original extraction and compiler identities):

- 119840 vectors; 31660 original -1 returns; includes all 65536 Fragment offset field values, 256 initial Next Header values, all 256 length bytes for each supported variable extension, 12/13 chain boundaries, repeated fragments, all truncations and seeded mixed-chain cases.
- 12 invalid ABI guard cases; 6/6 compiled semantic mutants detected.
- HIA source SHA256: `ef64b487c02ea861b1c02c5a428de6aba78751ef31b1e94bb8a62d6ceeb79`
- Original extraction C SHA256: `cbe37c322b0806aff225f6475f93c828431093debf1be9c5accd5cbb0363c2ac`
- Core compiler SHA256: `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`
- Native ELF object SHA256: `3ddf4a54ec95a58e6886a48d36b469e6b8ad4dde74440835510c3e4cefd65c10`
- Native text SHA256: `91932703a9c245ba577c4275da9ce6f7b55da3ace5838a79ad3211b42e7afc0b`

No default network route, physical NIC, nonlinear skb, full Linux network stack, production acceptance, or full migration is claimed. Existing IPv6 fixed endpoint path remains unchanged until network-owner integration is qualified.
