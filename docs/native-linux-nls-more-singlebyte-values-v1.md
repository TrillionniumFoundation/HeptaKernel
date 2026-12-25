# Ordinary CP850, CP866 and ISO8859-7 fixed-byte mappings

Three additional distinct pinned ordinary byte/Unicode and case profiles using the unchanged packed generator and exact C corpus. Six exports each (two private table callback profiles and four fixed header helpers), 4/5/4 original sparse pages respectively, actual shared typed LE16 provider and wrong packed-table negative. No registry, loading, module, actual filesystem state or production adoption.

Each exhaustively compared 135,946 C-valid rows, 407,838 C comparisons across all Unicode16 and byte-pair inputs (total 407,838 valid and 1,223,514 C). Exact no-access counts 65,367/65,369/65,377 and case fallback 9/0/36. CP850 and CP866 all nonzero forward bytes roundtrip. ISO8859-7 has six unsupported zero-mapped bytes 0xa4,0xa5,0xaa,0xae,0xd2,0xff; every nonzero Unicode forward mapping roundtrips. Exact table/source/object/stream identities in per-profile receipts. Full Linux HOLD.
