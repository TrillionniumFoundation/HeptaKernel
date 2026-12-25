# Base64 v8: real full-group write improvement, original C HOLD

Same fixed anonymous copied-byte common caller, original C bodies, old HIA and previous both-stack-pass joint candidate. Two fresh rounds each verify 302,400 timed actual calls and 778,898,880 supplied bytes, checking every return, full destination/tail/canaries. Reference C O0/O2 signed/unsigned outputs agree. All included actual ELF files independently rebuild identically. No actual original kernel benchmark, allocation, random source, file/network/security processing or production. The original strict C signed-shift diagnostic remains separate and unchanged; valid-only cost makes no claim about malformed behavior (independently verified).

Paired median candidate/reference ratios (lower is better):

| comparison | A | B |
| --- | ---: | ---: |
| v8 decode / previous joint decode | 0.708 (0.641–0.738) | 0.748 (0.601–0.817) |
| v8 whole caller / previous joint | 0.741 (0.711–0.754) | 0.812 (0.626–0.841) |
| v8 decode / old HIA decode | 0.869 (0.830–0.953) | 0.846 (0.827–0.879) |
| v8 whole caller / old HIA | 0.869 (0.840–0.959) | 0.860 (0.825–0.892) |
| v8 decode / original C O2 | 133.268 | 131.123 |
| v8 whole caller / original C O2 | 121.554 | 120.797 |

All eight decode and whole-caller pairs favor v8 over both previous joint and old HIA. Encode source bytes are exactly unchanged from previous joint, so observed encode timing differences are explicitly not attributed to a source optimization; host/link-layout effects remain confounded. V8 is a verified local improvement retaining both strict engineering bounds, but original C performance remains far open and production is not enabled. Two full actual reports A `492ea40c02063963ed3652d4ce31bf7cbb14ff1521dac167858f03071f9df323`, B `89336280057878512eefd69aeaaa988784281e2776888e47beb20ee79d5723a9`.
