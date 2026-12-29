# Ordinary parse_option_str / next_arg evidence

The preserved native campaign contains 5,264 ordinary, 128 geometry, seven original
sequential, six extra reuse, 43 protected child, and three incorrect-source calls.
The actual totals are 5,448 correct / 5,451 total HIA calls, 5,451 C-wrapper calls,
5,451 immediately adjacent getter calls, 5,312 original algorithm entries,
32,706 attempt/return events, four caller input updates, and 21,772 allocation
occurrences. The getter upper word is fixed zero; no WARN counter exists.

All 108 frozen inputs, 609 native artifacts, four builds/eight export paths and
30 actual C depfile inputs are retained. Three whole original C units and seven
exact regions were used. Whole vsprintf.c, string.c and string_helpers.c were not
compiled. The existing 65,536-byte stack gate is unchanged; parse/next_arg require
13,936/19,552 bytes. Two original saved public replays each consumed 747 files,
rejected 380 malformed records, blocked four forbidden-execution probes and used
four restricted static decoder subprocesses. They made no new target/C/getter/
compiler/library calls. The retainer does not rerun those replays or decoders.

## Separate source and synthetic stages

The saved pure Python source campaign contains 5,280 source calls and 10,564 events,
including four caller updates. All 5,135 unique gzip load traces (9,553,926 compressed
bytes) remain present. Data verification reconstructs every root with four-byte load
records and stores at their saved loads_before positions; it does not interpret HIA.
The 5,280 corresponding source/native inputs and outcomes are associated exactly.
Synthetic reader records remain synthetic and original KUnit literals remain data.
No original kernel test or consumer was executed.

The three historical SOURCE_ONLY commits are 66461c4f5ff9af19bb0da7b19ce9cb6be23348e6 (18 files),
8c3e7abe3da2df7f9b5cb19f0593fb18108edd56 (38 C files), and 9592a5819efe469c7e988b810f06fbf366c29cd6 (four harness files).
Their original prose and reports remain separate from final publication documents.

## Process provenance

Twenty-nine selected original processes have complete terminals and full streams;
27 have launched start envelopes. Job 1a2c36520ab-49c7-199be lacks its original
start envelope in those documents. The root C writer 1a2c37913fd-49c7-19c64 first
reported launch_unknown, then completed the same job with exit 0 and full streams;
it is not a final UNKNOWN task.

Controller recovery retains 44 exact runtime files for five original successful
jobs. Three overlap the selected set and two are additional, for 31 distinct jobs.
These are original runtime files, not recreated MCP response envelopes. The source
interpreter start recovered verbatim from the visible transcript is labeled.
A 1,331,930-character author request was rejected before a job existed; its full
request body was not saved before controller reset. Its surviving original rejection
metadata is retained, and missing bytes are not invented. One prior pure-review
process remains a recorded exit-1 failure. New data-preparation jobs are separate.

## Complete archive

Full archive: **15826752 bytes**  
SHA-256: **a3fed080f3db558eae15a5ad5864608b4c29505bb35c9adf1fa6a89a401dc788**  
Git blob: **95cb043147ab0a819441caf7dd7fbb4415c8e232**

archive-parts.json specifies 4 ordered parts, each at most 5242880
bytes, with exact offsets/lengths/SHA/Git identities and the full concatenated-stream
identity. The original compressed stream bytes are unchanged by splitting.

| Part | Bytes | SHA-256 |
| --- | ---: | --- |
| evidence.tar.xz.part-0000 | 5242880 | 8eea0c6da9e5f5a60ff0c4ef0f186107fcd0207d0d3afc720f3fd38dca61865f |
| evidence.tar.xz.part-0001 | 5242880 | 6a9d666acd37fdd589dae3c593d9003891e4aa824ce092ba2c85afa6a08f2177 |
| evidence.tar.xz.part-0002 | 5242880 | 0a34bfe974615a8714edbbbc9bbda34fb90de66f11587ae6438a068ae1b04cc3 |
| evidence.tar.xz.part-0003 | 98112 | b4cef3f716ab14a0f8ec480daa1ac6d860dcffbe21bb4bce0e11913823dfb706 |

There are 6693 logical files / 5914
unique objects, 158157797 logical / 129970246 unique
bytes. The archive reader reads every part and every member, without extracting.
Original absolute paths are provenance labels only. Owned payloads are limited to
the helpers work root and two exact compiler profile roots; /usr entries are
system prerequisites. Other modules and stopped tasks are not traversed.

    python3 -I -S -B tools/retain_linux_cmdline_helpers_v1_evidence.py \
      --verify-archive validation/native-linux-cmdline-helpers-v1-20261228/archive-parts.json \
      --expected-sha256 a3fed080f3db558eae15a5ad5864608b4c29505bb35c9adf1fa6a89a401dc788

Eight text artifacts accompany the parts: manifest.json, archive-parts.json,
native-report.json, saved-replay-report.json, process-observations.json,
terminal-statuses.json, summary.json and README.md. The native/producer reports are
exact raw byte copies; the complete root replay is also archived. Original JSON
and all u64 text remain unchanged. The package operation's own final terminal is
saved separately after packaging, because it cannot be inside its own completed
archive.

No old interpreter/oracle/verifier, compiler, decoder, C/HIA/getter, library, mapping,
child or guest is executed by retention. Global Linux acceptance remains HOLD and
default-runtime adoption false. This evidence concerns ordinary owned resident
buffers in userspace; it does not claim kernel integration, concurrency, arbitrary
aliasing, intermediate native-store tracing, physical operations or guest coverage.

## Git delivery of the process observations

The retainer's original 73-file output remains unchanged. This Git delivery contains 74 paths: `process-observations.json.gz` replaces the large uncompressed JSON, and `delivery-format.json` records this lossless transport mapping. The source files, native reports and four archive parts retain their original bytes. This README is a delivery copy with this section appended.

The original JSON is 22,682,959 bytes, SHA-256 `2e32e1e084977e79da0b94173ee6eb683c610bc3dd8231a56faff1e136774a26`, Git blob `b7f3714e927847bcd4138ae8839bb61aa78642c2`. The gzip delivery is 3,844,958 bytes, SHA-256 `7f8d398acb182ce9108aea710c41b59942f83e2f490a975ee6e37d5cb8597c2d`, Git blob `d8135b861650ccef7534963bd7a54d3d3c65376c`. The gzip timestamp is zero. Full decompression was compared byte for byte with the original JSON.

From this validation directory, reconstruct the retainer's original JSON with:

```sh
gzip -dc process-observations.json.gz > process-observations.json
sha256sum process-observations.json
```

The SHA-256 output must be `2e32e1e084977e79da0b94173ee6eb683c610bc3dd8231a56faff1e136774a26`. The compression changes only delivery; the retainer itself still emits the uncompressed JSON.
