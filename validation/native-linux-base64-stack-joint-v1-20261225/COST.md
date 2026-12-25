# Base64 strict-stack candidate: matched original C cost remains HOLD

Two fresh observations use the same bounded deterministic anonymous input sizes and original C bodies, with actual C O0 and O2 signed/unsigned reference and old/new HIA. The timed workload includes 0,1,2,3,64,1024 and near-maximum encode lengths, derived valid encoded bytes and maximum decode length262144. Original excluded benchmark with allocation, random and kernel timer remains excluded. Both rounds compare 302,400 actual timed calls covering 778,898,880 supplied bytes, each entire destination and canaries checked against the original C reference. The strict original C signed-shift UBSan failure remains recorded; these cost arms are ordinary unsanitized C profiles and do not claim strict original C UBSan success. Malformed and partial-output semantics are established by the complete independent replay, not this valid-only benchmark. Two independently rebuilt roots reproduce all ELF bytes.

Paired median candidate/reference ratios (lower is better):

| comparison | A | B |
| --- | ---: | ---: |
| joint encode / old HIA | 1.156 | 1.092 |
| joint decode / old HIA | 1.183 | 1.208 |
| joint whole encode+decode / old HIA | 1.175 (1.144–1.250) | 1.174 (1.019–1.250) |
| joint encode / original C O2 | 104.882 | 95.547 |
| joint decode / original C O2 | 189.988 | 183.521 |
| joint whole encode+decode / original C O2 | 150.928 (122.758–168.674) | 148.515 (133.734–182.857) |

The both-export strict stack and semantic result stands, but the candidate is slower than old HIA for all eight whole-caller pairs; performance promotion rejected and original C performance HOLD. Preserve the original providers and candidate separately, no production or actual kernel adoption. Small-band clock overhead and host variation retained. Independent full corpus results remain identical to old outputs.

Reports A SHA-256 `40e3d2460e38380c9f3cebda0dc489f09ba439b97c1a3cb5852e37e4cb0727ed`, B `af57b389ad75743e122befd813818463d6802fff3d6cbde3359cf33d0f98e3ff`.
