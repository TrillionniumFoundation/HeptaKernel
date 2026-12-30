# Linux in_aton R2: retained ordinary observations

R2 source: 16cbef94e89c1f9c881dfe96dee2b122e1c0610a.
Unchanged original-C implementation: a355ed2c0f7ae75e21f5149b9721c44bd1938729.
Native pin revision: 04670543f1cf2ab7b5317030ea6f7d5e587c75d8.
Default adoption remains **false**; full Linux acceptance remains **HOLD**.

## Original failure and precise correction

R1 source interpretation and its 87-input synthetic preflight remain historical
source/data evidence. First R1 compilation returned 2 with empty compiler streams.
Outer job 1a2c4ad2ac5-49c7-1bfa1 returned 2, with 353 stdout bytes and 1,339 stderr
bytes. It made one subject attempt, no second subject compile, no core gate
compile and no target call. Internal code 65 is only a static contract inference.

The private byte-order helper used checked shifts without declaring trap.
R2 adds only trap to that HIA declaration; the numerical body and public calling
convention are unchanged. The author now enforces the fixed effect contract.
Four templates and seven source refusal controls were checked before R2 compilation.

R2 source interpretation recorded 1,112 calls, 9,552 virtual loads, zero stores,
four reused-object calls, two caller updates and three incorrect witnesses.
The independent saved-data audit found all R1/R2 numeric and access fields equal
apart from four reused-object identity occurrences. It did not rerun the model
or the original 13 literal checks.

The R2 snapshot has 89 files: 76 unchanged, 12 changed and one added inert
effect-contract fixture. Its runtime closure has 88 inputs. The old 87-input
synthetic run is not relabeled as an R2 run. Original C, memory, reader and Make
implementation bytes remain unchanged; all changed identity pins are explicit.

## Completed native observations

There are **1200 HIA calls**,
**1200 C wrapper calls**,
**1200 getter calls**, and
**1153 observed original C entries**.

The schedule is 1,105 ordinary calls (1,102 catalog plus three shape records),
64 geometry, four same-allocation, 24 protected-child and three wrong-template
calls. Correct calls total 1,197. Journals contain 7,200 attempt/return events,
two separately counted caller updates and 2,394 independent guarded allocations.
All 88 runtime inputs, 397 artifacts, complete roots, guards, loaded text,
compile logs and protected child outcomes are retained.

The 24 protected children comprise 12 admitted resident read-only cases, six
resident required-byte refusals, two empty no-access probes and four shape
no-access probes. Two use null pointers. Inaccessible bytes are never reported
as observed. The actual original entry marker is volatile; its upper word is
fixed zero, not a warning counter.

Actual C compilation had nine dependencies, two dynamic exports and zero
undefined imports. Seven exact original regions and ten complete parent files
remain bound. No whole original kernel translation unit or public header is
described as compiled. Signed plain char, modulo-32-bit group arithmetic, full
group OR, dot/newline handling, fourth-separator stopping and the fixed
little-endian htonl chain are preserved.

All four actual builds retain body stack 2,936 bytes, entry-inclusive peak 2,944
and required 12,928 under the unchanged 65,536-byte policy. They made eight
subject and four core gate compiler calls. Each incorrect implementation was
compiled twice, admitted and actually called once.

The sole public saved replay read 515
identity-bound inputs, recomputed four builds/four export paths, rejected
159 malformed records and blocked four probes.
Four static decoder processes and four paired spawn observations are separate
from zero new targets, C/getter calls, compilers, library loads and target children.
No additional producer replay was run.

## Process and file preservation

Auxiliary data writer 1a2c4ce3895-49c7-1c3e5 has an observed exit-0
terminal, but its complete original stream reads are absent. It is not a required
qualification phase; the gap remains explicit and no streams are synthesized.
Required source, R1 failed compilation and R2 build/native/replay phases retain
their actual launch, terminal and complete logs.

The shared root receipt also contains the previously completed IPv4 archive
reader 1a2c4e14953-49c7-1c62a. Root retained its complete original acquisition as
an exact local copy. It is auxiliary provenance, not an in_aton qualification
phase or an additional in_aton replay. No archive reader was rerun to recover it.

Exactly six in_aton workspaces are collected. Only report-named fixed core and
disjoint inputs are retained. UUID contributes exactly build-r1/report.json and
build-r1/subject.so as inert data; its workspace is not recursively collected. Two exact historical
compiler-contract files named in the R1 diagnosis are also retained: the locked
selfhost generator and names module from string-util-v1/compile-diagnostics-r1.
That directory is not recursively collected.

There are 1099 logical files,
472 complete payloads and 45038525
logical bytes. Absolute original paths, sizes, SHA-256 and Git blob identities
remain bound. /usr prerequisites are identified separately.

manifest.json is the first archive member; its bytes equal the external
retention-manifest.json. Other members are named objects/<SHA256>. process-observations.json.gz losslessly preserves complete
raw UTF-8 acquisition documents and exact original integer lexemes. Original
documents are also archived individually. File presence does not imply process
success. Protected children are separate from durable H process jobs.

## Verify every payload without extraction

Archive size: 2830080 bytes.
Archive SHA-256: e2dbde633426e0a91fce1ac9794ea51f6ba131ed9d6a4dcbfe50c5df9004e70a.
Ordered parts: 1, each at most 5 MiB.

    cat evidence.tar.xz.part-* > evidence.tar.xz
    sha256sum evidence.tar.xz

From the repository root:

    python3 tools/retain_linux_in_aton_v1_evidence.py \
      --verify-archive validation/native-linux-in-aton-v1-20261228/archive-parts.json \
      --expected-sha256 e2dbde633426e0a91fce1ac9794ea51f6ba131ed9d6a4dcbfe50c5df9004e70a

The standalone reader checks every part, member and canonical identity without
extraction, project import, model, interpreter, compiler, target, decoder or saved
qualification execution. Its result records data retention only.
