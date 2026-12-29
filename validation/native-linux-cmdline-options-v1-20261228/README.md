# Ordinary HIA get_options qualification

This package retains the completed bounded Linux `get_options` adapter campaign.
The fixed original Linux commit is `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The 29-file SOURCE_ONLY publication `728a6c966a2c349ad90fccba72168985b71df5ca` and the 25-file reference/
harness SOURCE_ONLY publication `84cd3b83ff912693a70d7c60f941473a6ca8a643` are retained with
their complete commit-path readbacks. Neither earlier publication is relabeled
as having executed native code.

## Actual calls and recorded memory

| Observation | Count |
| --- | ---: |
| Ordinary cursor/count/range cases | 5,183 |
| Additional alignment/geometry calls | 144 |
| Same-allocation calls across four sequences | 17 |
| Protected-boundary fork calls | 44 |
| Correct HIA calls | 5,388 |
| Deliberate incorrect-implementation witness calls | 3 |
| Total HIA calls | 5,391 |
| Original C wrapper calls | 5,391 |
| Immediately paired getter calls | 5,391 |
| Entries into the original C function | 4,972 |
| Attempt/return event records | 32,346 |
| Separate observed between-call input updates | 13 |
| Independent ordinary/protected allocations | 21,512 |

Every recorded HIA/C root and its accessible guards is retained before and after
its call. The 44 actual fork children retain nine files each: complete empty
stdout/stderr, normal-zero wait status, observed mapping/protection calls,
full central-page bytes, inherited library text and six call events.
Their categories are 16 resident parsing cases, eight admitted quick-input
no-access probes, 14 raw shape/capacity no-access probes, two empty parsing-input
no-access probes and four missing-NUL no-output-access probes. The 176 observed
central pages contain 720,896 bytes before and 720,896 bytes after target calls.
No inaccessible guard bytes are claimed observed. Quick inaccessible-input
probes are explicitly raw-ABI access-order tests; they do not establish general
ownership for inaccessible pointers.

Full raw u64 nints, the signed32 low-word projection, declared ABI lengths,
actual resident roots and signed mmap fd -1 remain distinct. Original entry is
derived from shape/capacity and conditional NUL, never from a zero cursor or
zero/negative final count. Original C initializes and unconditionally copies
back every complete output int slot, exposing uncounted writes and preserving
partial trailing bytes. The getter's upper word is fixed zero, not a WARN counter.

The three incorrect variants were each separately double-compiled, admitted,
loaded and called once. Their actual wrong observations remain separate from
correct calls. The historical 5,186 interpreted-source calls and synthetic unit
fixtures contribute zero native calls. Four exact historical donor files are
raw data dependencies only; no foreign qualification is rerun.

## Build, C and saved replay closure

All four actual builds retain the unchanged stack policy:
`3 * (9304 + 8) + 4096 = 32032 <= 65536`.
The body is 9,304 bytes, entry-inclusive peak 9,312 and required policy budget
32,032. The correct build was explicitly reused. Eight original subject
compiler outputs and four original admission-gate outputs are retained.

The C build records exactly 27 actual `-MD` dependencies, two dynamic exports
and zero undefined imports. Complete cmdline.c, kstrtox.c and ctype.c are compiled.
Four exact vsprintf.c regions are compiled: simple_strntoull (2057,610),
simple_strtoull (2939,147), simple_strtoul (3383,122) and simple_strtol (3796,175),
where each pair is byte offset and length. The complete 92,468-byte parent is
retained; it is not described as a whole compiled translation unit.
The actual LP64/GCC invocation includes -fno-strict-overflow and -fwrapv.

Both actual public saved replays passed against 742 observed inputs. Each
recomputed four original static builds/four export paths, rejected 215 malformed
records and blocked four execution probes. Each used four precisely allowed
static decoder processes with paired spawn observations. New target children,
HIA/C/getter calls, compiler calls and target-library loads were all zero.
This retainer invokes no decoder, original verifier/oracle, compiler, target,
library, mapping, fork child or guest.

## Original process facts

The fixed original process inventory has 23 complete durable h jobs, including
two preserved nonzero attempts: the synthetic duplicate-control-label failure
and a data-receipt writer's atime comparison failure. Their later corrections
are separate actual jobs. The 44 protected fork children are counted separately.

One post-qualification data-writer operation remains **UNKNOWN**:
`heptakernel-b6dee9659703-options-root-complete-report-readback-acquisition-r1`. No job ID, original start response or terminal was
obtained. Its 881,151-byte output receipt exists and its complete SHA256 is
verified. Existence is not used to infer a terminal or success, and the writer
is not repeated. This uncertainty does not concern the correct build, actual
native campaign or either saved replay; all four have authoritative terminals
and complete original streams.

The input snapshot has no .git. It retains 50 fixed baseline files, 16 complete
Linux originals and three typed-parent data fixtures. All 102 native inputs
remain byte-identical. Every raw JSON/u64 payload is archived unchanged.
The frozen 5,684-reference table binds exact document/JSON-pointer/target bytes;
198 historical aliases have explicit retained targets. No public-reader live
hash search or path rewriting is used. The unrelated next-module preparation
directory and transport lock files are outside this qualification.

## Archive identity and verification

- Archive: `evidence.tar.xz`
- Bytes: 8635048
- SHA256: `641de35c9b19a5e1ccad3cb7f698891ad7bb36a5ca81b547e102517c554b676f`
- Logical files: 1697
- Unique payloads: 720
- Logical bytes: 102008949
- Unique bytes: 83775048

Every archive member and manifest identity is read completely and checked by
SHA256 and Git blob identity. Verification performs no extraction:

```sh
python3 tools/retain_linux_cmdline_options_v1_evidence.py   --verify-archive validation/native-linux-cmdline-options-v1-20261228/evidence.tar.xz   --expected-sha256 641de35c9b19a5e1ccad3cb7f698891ad7bb36a5ca81b547e102517c554b676f
```

Eight evidence artifacts accompany 55 source/documentation files. This is
ordinary host adapter qualification. No kernel consumer, guest, default runtime
or full Linux acceptance is established; full acceptance remains HOLD.
