# Original Linux IPv6 TLV locator (read-only)

Pinned Linux 7.3.4 `ipv6_find_tlv` from locked `exthdrs_core.c`, with original two-byte option header layout and `IPV6_TLV_PAD1` constant. Linear capture only, no skb tail mutation, option execution, route/queue operation or TX. Input is 8-byte little-endian command (offset u32 with 0..INT_MAX-2048 supported, target full signed int32) followed by actual captured bytes (0..65575). Negative or overflowing offsets are ABI-refused to avoid original invalid pointer/signed-int overflow; negative/wide target types are valid original search inputs that never match u8 type. The ordinary original return -1 denotes absent/malformed, positive offset is raw packet-relative location. ABI refusal -22. Output buffer remains entirely untouched.

Checks original extent of whole extension first; then target type comparison before that target's own length parse. Pad1 advances exactly one byte. Other skipped option requires two remaining bytes and complete claimed length. Therefore a matching target may have no length byte or an oversized length; malformed preceding option may still prevent later matches; this is a location primitive, not semantic option validation.

491,130 original C/native vectors, 120,934 found, 370,196 absent/malformed, 65,355 found before target's own malformed/missing length, 144,407 signed-negative or wide target types; 11 ABI guards and five independently compiled mutants rejected. All 256 option types/lengths, entire extension hdrlen range, capture boundaries, last-byte target match, malformed preceding option, and seeded chains. Generated test cases respect supported max capture; original behavior outside fixture scope is not claimed.

```json
{
  "compiled_mutants_rejected": [
    0,
    1,
    2,
    3,
    4
  ],
  "elf_sha256": "53904a51bf7d8bdc02879c6b43096f081d3f8370732272c5d99171f5d1c2e0ab",
  "found": 120934,
  "guards": 11,
  "negative_or_wide_type": 144407,
  "no_option_execution_or_tx": true,
  "not_found": 370196,
  "original_extraction_sha256": "05c15dfce7320200c79ac18efff4a96d4768a60c0981942647afd6840ea1440c",
  "source_sha256": "9050741f74ef4ec9621090a7072e7cd359bd5fba22c91d505d216bfee1ba13e3",
  "target_before_own_length": 65355,
  "text_sha256": "3830523dd292072a355cdb9fae8cc8b35d4f2cff35857dd3206b32bf2ff7dce5",
  "vectors": 491130
}
```
