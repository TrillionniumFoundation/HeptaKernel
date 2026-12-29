# Frozen ordinary UUID/GUID native evidence

This package preserves complete existing observations and their source/compiler/artifact bytes.
The retainer and its archive reader perform byte and saved-record checks only. They do not run
the original verifier, static decoder, compiler, HIA subject, C wrapper, getter, library,
mmap/mprotect/munmap, target child, guest or kernel consumer.

## Qualification recorded by the original campaign

| Observation | Actual original count |
| --- | ---: |
| Ordinary correct HIA calls | 13,951 |
| Geometry calls | 72 |
| Same-allocation calls | 9 |
| Protected host-child calls | 25 |
| All correct HIA calls | 14,057 |
| Compiled incorrect HIA calls | 3 |
| All HIA / original-C wrapper / getter calls, separately | 14,060 each |
| Selected original API entries | 13,909 |
| Attempt/return records | 84,360 |
| Separate between-call input updates | 6 |
| Independently owned allocation occurrences or mappings | 36,520 |
| Frozen native source inputs | 84 |
| Original native artifact files | 412 |
| Actual original-C depfile inputs | 19 |

The 84,216-line main event journal contains 84,210 attempt/return records and six
input-update records. Twenty-five protected children contribute a further 150
attempt/return records. Updates are not function calls.

Each saved replay rejected 154 malformed records, rechecked four builds and twelve
export paths, recorded four pinned static decoder invocations and four blocked
execution probes, and retained 526 input identities. These were the original two
saved-result replays. They are not rerun by retention.
The original replay reports retain their legacy new_child_processes=0 field unchanged.
It describes new target/protected children, not all child programs: each original replay
actually ran four separately recorded static decoder programs. Derived summaries keep
static_decoders=4 and label new target-child, subject, wrapper, getter, compiler and
target-library counts separately as zero.

## Memory and observation boundaries

The three success/refusal/recovery sequences retain their actual allocations.
Only captured input bytes change in six separately recorded transitions; each transition
starts at the prior actual postimage and ends at the next call's actual preimage.
Outputs, allocation addresses and guards remain continuous.

The twenty-five fork children retain all nine files per child, including process
wait/exit/timeout results, full stdout/stderr, events and inherited HIA/C before/after text.
Nine calls use admitted fully resident views. Sixteen are explicitly raw-ABI shape
negatives with inaccessible data pages; they are not huge admitted resident views.
Eighty-six ordinary three-page mappings retain all 352,256 accessible middle-page bytes
before and after. Inaccessible guard bytes are not claimed observed. The original
mmap fd=-1 remains a signed integer. These children are separate from the eighteen
original durable h processes, and use inherited target libraries plus the recorded
ctypes.CDLL(None) system mapping handle.

The getter's upper word is observed as fixed zero. No warning-request counter exists.
Before/after records do not measure intermediate stores or prove concurrency safety.

## Original stages and immutable identities

SOURCE_ONLY commit: 5348be2ba7d9f8edcb1a3f2a5c5b63d87f9ecbde.
Fixed HeptaKernel input snapshot: e9b680f0c96466f6cf9bde09fb5b20ea61105da3; it has no .git directory.
Fixed Linux original revision: 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
The original repository prose, original source-publication prose, and final native prose
remain separate complete files. The current reader was corrected before native execution
and is pinned by all 84-input native and replay records. Three historical fields still
bind the complete earlier reader snapshot; their original paths and bytes are not rewritten.

The author/source interpreter, synthetic reader preparation, actual native campaign,
and actual saved replays retain separate reports and process receipts. Source-only
interpretation and synthetic controls receive no native credit.
The earlier failed retention preflight and its complete source/receipts are also retained.
That control-record schema mismatch was corrected only in the new byte retainer; original
native observations, saved replays and their qualified source snapshot were unchanged.

## Archive and files

The eight artifacts are manifest.json, evidence.tar.xz, native-report.json,
saved-replay-report.json, process-observations.json, terminal-statuses.json,
summary.json and this README. The native report and producer replay copies retain
their original bytes. Both producer and root reports and all raw inputs are inside
the archive. All original acquisition JSON, stdout/stderr, journals, protected pages,
source snapshots, compiler outputs and complete C/HIA ELF/text bytes remain recoverable.

The archive manifest maps each original absolute logical path to a SHA-256-addressed
payload. Deduplication is lossless; original file bytes, lengths and Git blob identities
are checked. The first tar member is manifest.json, followed by every unique payload.
No archive member is extracted by verification. /usr tool binaries remain explicit
pinned system prerequisites; their metadata is not a claim of packaging the whole OS.

The 331 relative identity fields have exact pinned document/JSON-pointer bindings.
There is no generic permission to resolve relative paths. All three historical reader
conflicts resolve only to their exact retained old file.

Archive bytes: 4053168.
Archive SHA-256: acb39a0d807e45121dce8553430ca463871c44e5532e7b58297c44906c76a3ec.
Logical files: 703.
Unique payloads: 344.

Run the standalone full-member reader:

```sh
/usr/bin/python3.14 -I -S -B tools/retain_linux_uuid_guid_v1_evidence.py \
  --verify-archive validation/native-linux-uuid-guid-v1-20261228/evidence.tar.xz \
  --expected-sha256 acb39a0d807e45121dce8553430ca463871c44e5532e7b58297c44906c76a3ec
```

The command checks every archive member. It does not recreate native qualification
or execute the original proof gate or saved replay.

Default runtime adoption remains false. The EFI consumer, random generation, syscalls,
physical memory, devices, guest behavior and whole-kernel coverage are not qualified
by this component. Full Linux acceptance remains HOLD.
