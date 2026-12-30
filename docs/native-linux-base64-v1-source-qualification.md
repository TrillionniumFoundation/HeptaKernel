# Linux Base64 HIA source qualification

The two exports in `src/linux_base64_v1.hepta` passed the first complete source interpretation campaign. The [initial source-design draft](native-linux-base64-v1.md) records the fixed ABI, arithmetic bounds and exact original Linux behavior; its pre-execution status describes the earlier frozen draft.

## Actual results

| Observation | Count |
| --- | ---: |
| Ordinary calls | 9,006 |
| Invalid metadata calls | 40 |
| Calls reusing the same Python bytearrays | 8 |
| Explicit caller updates | 3 |
| Deliberately incorrect source calls | 3 |
| Total interpreted calls | 9,057 |
| Source byte loads | 219,135 |
| Destination byte stores | 203,414 |
| Maximum observed instructions per call | 425,473 |
| Maximum internal call depth | 2 |
| Original Linux literal checks | 60 |
| Related original alphabet calls | 6 |
| Mathematical capacity checks | 380 |
| Rejected structural mutations | 16 |

Every ordered load/store trace reconstructs both complete roots. Successful conversion writes its exact prefix. Admission refusal performs no byte access. A late decoding error preserves completed quartets already written. The independent oracle uses standard-library encoding, a maximal valid-quartet prefix and canonical tail re-encoding. Same-allocation checks retain actual Python object identity and destination contents through eight calls and three caller updates.

The complete HIA is 34,176 bytes, SHA256 `d6a391959451727fe0e365475914a88a755e2ef218838f4861ed09654d66d16f`, Git blob `2fc02b9448862f89edf9481c73fdb77af558577b`: four functions, 80 blocks, 434 instructions. Four complete typed-parser definitions and the complete instruction interpreter method match their retained IPv4 donors byte for byte.

The original C and KUnit files are pinned to Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. All 60 literal calls retain exact source offsets, lines and storage; the six related calls preserve their original binary sample and alphabet relationships. No KUnit registration, random producer or benchmark ran.

## Actual jobs and evidence

The unique author check, `1a2c49f8c44-49c7-1be4d`, exited 0 with complete stdout 275 bytes and empty stderr. [author-check.json](../validation/native-linux-base64-v1/source-r1/author-check.json) is 16,112 bytes, SHA256 `1c6f27d773186c82bd5baa0d30781da35708490ed17f4007703813bf8b897fa3`.

The unique source campaign, `1a2c4a3d51d-49c7-1beab`, exited 0 with complete stdout 373 bytes and empty stderr. [source-evaluation.json](../validation/native-linux-base64-v1/source-r1/source-evaluation.json) is 32,961 bytes, SHA256 `c1c36447f79ab78cd5d459b5d28e71b4e55ea2f543c6adb46c1d3d767801b038`.

The full working evidence retains original requests, start responses, terminal states and complete streams. The combined acquisition record is 72,522 bytes, SHA256 `df33c443f4124e4a924873911f68666c6b4d2ab0b9803bd685aacdceb27881f0`. Full journal, catalog and caller updates remain retained for the later native evidence package:

| Local source-r1 artifact | Bytes | SHA256 |
| --- | ---: | --- |
| source-observations.jsonl.gz | 2,145,453 | 2f9250b6ea1104d6353ca1788a3ac5467354389c16c1436c48840e44174ba787 |
| case-catalog.json | 3,517,898 | e1afb8176775f5e023a464b8e238be883777d0ab730c391c1ce475e49b66a9f4 |
| caller-updates.json | 801 | 16d441a285bbd2d3b429001cac5beb48f4620f1ea215c0a36f99e06434324d58 |

Those three full local data files are not included in this source-only publication.

## Reproduction and next gate

Use Python with assertions enabled and a new output directory:

```sh
python3 -I -S -B tools/author_linux_base64_v1.py --check
python3 -I -S -B tests/linux_base64_v1_source_eval.py --output /absolute/new/base64-source-output
```

The evaluator writes full source traces, cases, caller updates and the exact wrong-source witnesses, and forbids target execution, subprocess launch and network activity. Invalid large metadata is rejected before byte access. Allocated samples include 4,097 and 8,193 input bytes; no metadata-admitted huge view uses an undersized allocation.

This qualification has zero C or HIA machine-code compilation, target library loads, native entries and guest calls. Original-C comparison must use the documented GCC signed-shift extension with the declared LP64/int32/8-bit profile. Native stack measurement, differential execution, public saved native replay and runtime adoption remain distinct next gates. Global full-Linux acceptance remains HOLD.
