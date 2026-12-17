# COMPARE arithmetic CI: a separate measured-toolchain method

## Current state

This package is a source-only corrective revision of the arithmetic collector.
The prior collector826b and the same workflowf218 actually ran in
run50123595846/job154551937309 and failed. That failure remains unchanged.
The new collector972ee and method contractb6f6 have not been parsed with Python,
executed, or activated during this revision. The workflow's complete bytes are
reused unchanged; they must not be described as a workflow that never ran.

No solver, C compiler, C executable, HIA parser/model/compiler, kernel entry,
provider, guest, remote host process, or workflow was invoked to author or
check this correction. Root controls any later activation and scheduling.

The immutable arithmetic package remains the original22-file package
`986d5a95d65a6f6f8e0387852a557875a9aacd16`. Its independent source review is
`25c6acc580018d2ed37d414e1a0e146843e06185`. The original9517-byte HIA,
its ABI/configuration, the13 equivalence queries, the4 fixed negative controls,
and the9703-byte18-case C fixture are unchanged.

The new method is explicitly different from the old unexecuted execution plan.
That plan's actual tool bindings and outcomes remain null. This package fixes an
immutable Debian image and17 explicit package versions, then requires complete
measured tool/environment identities before tests and a complete second read
after tests. It does not turn a package name or a Makefile flag into a previously
observed native qualification.

Root may activate the two byte-identical active aliases after source review.
Only the existing project branch push can trigger the proposed job. This package
does not create or update a ref, activate a workflow, or schedule a run.

## Two different conclusions

The solver result concerns the full bitvector domain of the original formulas.
For each of Z3 and cvc5, the collector requires all13 named counterexample
queries to return UNSAT and all4 named incorrect-semantics controls to return
SAT. Names, order and answers are checked exactly. Extra lines, missing names,
unknown/error answers, stderr, nonzero exits, timeouts and incomplete streams
are failures. A process exit code alone is never acceptance.

This conclusion remains conditional on the stated arithmetic model:64-bit
signed subtraction and unary negation wrap modulo2^64, signed order is the
specified order, the batch/CPU product first wraps as unsigned32, and the later
precise comparison receives the same authentic raw signed value. A solver
answer does not prove a C compiler, HIA lowering, memory model, or live producer.

The C result is deliberately finite. GCC14 and Clang19 each compile the same
unchanged diagnostic fixture at O0 and O2. Every run must produce the18 original
case records and exact final summary. The collector independently computes all
seven expected fields using Python arbitrary-precision integers, signed-value
interpretation and explicit modulo operations. Both the real signed-C
expression and the fixture's unsigned expression must equal those fields.
The collector also checks the fixture's authored route/result/composed values.

The finite status is only `FINITE_COMPILER_CONFORMANCE_ONLY`. Four successful
programs do not prove all-domain compiler correctness. They do not execute the
frozen HIA or qualify its machine code. The S64_MIN case remains a conditional
full-domain arithmetic fact plus a finite observed compiler probe, with every
older FALSE/OPEN qualification left intact.

## Actual tool observation before any test body

The image is the already used immutable Debian trixie-slim digest. The selected
packages are fixed in the method contract, including Z3 4.13.3-1, cvc5
1.1.2-2+b3, GCC14 14.2.0-19 and Clang19 1:19.1.7-3+b1. Missing exact package
versions cause setup failure; there is no fallback to a newer version.

The workflow preserves the complete apt update/install argv, stdout, stderr and
exit receipt. The collector preserves raw dpkg status and the complete installed
package/version/architecture table. Transitive dependencies are measured as
actually installed; the source does not invent their future identities or
pretend they were all exact-pinned before dependency resolution.

Before even the version commands, the collector walks /usr/bin, /usr/lib,
/usr/lib64 and /usr/include without following directory symlinks. It also
captures the fixed loader configuration and package-status paths. Every regular
canonical file is read completely in1MiB chunks, with size/inode/mode/mtime/ctime
checks before, during and after the read. Symlink text and canonical resolution
are recorded. Selected solver/compiler/Python/loader canonical files must
actually occur in this whole-file inventory.

Each full scan admits at most32768 entries,256MiB per canonical file and2GiB of
canonical bytes. There are exactly two full scans on a successful path. Each
direct invocation additionally rehashes its selected executable before and
after use under the same per-file bound. All work shares the1500-second
collector deadline. These bounds describe input measurement reads, not output
artifact payload.

This avoids forcing a large LLVM shared library through the64MiB output-member
limit. OS tool/library/header binaries are not copied into the result archive.
The archive contains their full inventories, package records and raw version
outputs. It must never be described as preserving those OS binaries themselves.

The selected paths are /usr/bin/z3, /usr/bin/cvc5,
/usr/bin/x86_64-linux-gnu-gcc-14 and /usr/bin/clang-19. Six original metadata
processes provide the two solver versions, two compiler versions and two compiler
targets. Both compilers must report an x86-64 Linux GNU target. The original raw
streams and command records are stored before any query or C compilation.

The Clang version, target and compilation commands explicitly use
`--no-default-config`, documented in the Clang19.1 command reference. This
prevents implicit default driver configuration from extending the named
configuration. GCC's installed driver/specification files fall within the
measured system roots. The subprocess environment is a new explicit mapping,
with no inherited compiler flags, LD_PRELOAD, LD_AUDIT or library-search override.
The actual compiler -v stderr is preserved in full.

After all tests, the entire environment scan must reproduce the original
paths, links, identities, modes and version tuples; raw dpkg status must also
match. This is a pair of complete observations, not an atomic filesystem lock.
The method does not claim to have traced actual dynamic-loader selections,
dlopen calls or every runtime file-open event.

## Fixed direct-process matrix

| Class | Direct processes | Per-process wall limit | Acceptance |
|---|---:|---:|---|
| Tool versions and compiler targets |6|10 seconds|Exact version/target checks and raw complete streams|
| Two original SMT inputs on each of two solvers |4|120 seconds|13 named UNSAT and4 named SAT per implementation|
| GCC/Clang at O0/O2 |4|120 seconds|Exit0; all original compiler streams and complete saved products|
| Original finite C executable per variant |4|10 seconds|18 full result records plus exact finite summary|

A complete successful campaign has18 direct processes, without retry.
Compiler-internal assembler/linker subprocesses are part of the native C driver
invocation, share its isolated process group and resource limits, and are
described by the original -v output;18 is not a claim about the number of all
internal OS processes. There is no HIA compilation or privileged native entry.

Solver address space is1GiB, compiler address space2GiB, and each finite fixture
256MiB. Child file-size limits remain64MiB; process groups are bounded and
stopped before receipt closure. The workflow itself is limited to35 minutes.
If the collector's deadline is reached, it fails and retains original evidence.

C commands retain actual signed subtraction and the exact Linux abs macro.
Both compilers receive GNU11, the64-bit target, the chosen optimization,
`-fno-sanitize=all`, `-fno-strict-overflow`, explicit `-fwrapv`,
`-save-temps=obj`, and `-v`. GCC alone receives `-fno-trapv`, immediately
after `-fno-sanitize=all`; its original full argv order is unchanged. Clang
keeps `--no-default-config` before the shared flags and does not receive the
unsupported `-fno-trapv`. The complete raw command receipts retain the actual
compiler-specific argv, and the measured descriptor separates shared flags
from compiler-specific flags.

The original fixture has its own width/rank/range static assertions and signed
representation checks. None of its volatile reads or noinline attributes is
called READ_ONCE, a lock, or a live atomic operation.

Every variant retains complete preprocessed C (.i), assembly (.s), object (.o)
and executable. An additional Clang .bc file, if emitted, is also required to be
retained. Unknown or extra outputs are failures, not silently omitted data.
The fixture executable retains its original private executable mode0700;
other saved products and records have mode0600.

## Original-byte preservation and counts

There are25 fixed source inputs plus the exact current HEAD runner and workflow:
27 complete source copies. The fixed sources include all22 original proof-package
files, the real independent mathematical peer, the complete original transport
framework retained only as text, and the new method contract.

The successful archive has between92 and94 regular files. The only optional
difference is up to two original Clang bitcode products.

| Original category | Maximum files |
|---|---:|
| Complete fixed/own source copies |27|
| Complete original setup files |7|
| Before/after environment, raw dpkg status, measured descriptor |4|
| Complete stdout/stderr for18 direct processes |36|
| Append-only invocation ledger |1|
| All original compiled products |18|
| Original parent report |1|
| **Maximum original archive members** |**94**|

The complete gzip and archive manifest are two further physical output files,
so a successful output tree contains at most96 files. Original external setup
files remain separately available to the mandatory artifact action and their
bytes are charged again in the128MiB global payload check. Tools themselves are
not hidden inside this output count.

The same original limits remain:96 archive members,64MiB per original output
member,128MiB global physical output plus external setup, and24MiB total base64
characters across all planned log exports. The controller does not increase a
limit to fit a result.

One append-only original invocation ledger stores a start and result row for
each direct process. The prior complete prefix is checked before every append,
the new bytes are flushed/fsynced, and the entire appended file is read back.
The completed ledger has36 rows if all18 processes actually start and finish.
A failed spawn or incomplete phase is recorded honestly and is never retried.

The complete original gzip, archive manifest, parent report and invocation
ledger are planned together before the first FILE/PART marker. Each4096-character
part belongs to a full-file identity. All output names, raw bytes and modes are
checked against their initial recorded identities before packing, through
archive reconstruction, before exports and at final readback.

The upload action is always run, uses its fixed action commit, and includes
hidden files. The artifact remains mandatory even when all log exports succeed.
Remote artifact custody is deliberately false in the original collector report.

## Success and failure boundaries

The original parent status is `MEASURED_ARITHMETIC_RESULTS_PREPARED`: it is
written before packing/export and says that transport and official CI success
have not yet been observed. A separate terminal marker is printed only after
complete export and final byte checks. A later reviewer must require official
completed/success and the actual whole original transport; the original prepared
receipt alone cannot establish those facts.

The solver result and finite-C result are separate fields with their separate
acceptance rules. No field claims universal native compiler correctness,
actual HIA execution, authentic CPU/counter/precise-sum capture, live locking,
task lifetime, caller authority, or full Linux acceptance.

On failure the controller keeps original stdout/stderr, partial products,
the ledger, setup and any already valid prepared observations. It adds a FAILED
receipt, preserves the original exception, and never promotes partial output.
A failure archive/log export is attempted only if the complete original data
fits the same bounds. The mandatory artifact retains partial originals even
when transport cannot be completed. Existing prepared bytes are not rewritten
to turn a failed attempt into success.

## Preserved failure and the two narrow corrections

The exact original Clang-O0 stderr is373 bytes, Git blob
`cc95bbc5a31f84a57e523cdf0756ff0b3675244e`, SHA256
`35e44a27410e7c1f22772915f10f0342ae983cdd596e6b3633bab3e1f761aae3`.
It was fetched and hashed in full for this correction. The pinned Clang19
driver rejects `-fno-trapv`. The GCC option is therefore kept only in the GCC
argv; the C fixture, SMT formulas, compiler versions, sanitization/wrapping
flags, limits and all success predicates remain unchanged.

The failed compile had already created the exact directory
`run/products/clang-O0`. The original final inventory accepted only directories
implied by retained files, so that empty directory also blocked failure export.
The revised inventory additionally accepts only these four exact empty paths:

- `run/products/gcc-O0`
- `run/products/gcc-O2`
- `run/products/clang-O0`
- `run/products/clang-O2`

The extra branch requires the path to be an ordinary, non-symlink directory and
actually empty at observation. Every other directory must still be an ancestor
of an expected file. Every file still has to match its recorded complete raw
identity and mode. No directory creates a file-budget exemption, and the
96-file,64MiB-member,128MiB-global and24MiB-log bounds are unchanged. A failure
archive remains a failure archive; this correction adds no success fallback.

Root separately recovered the failed original artifact17150430459 and reported
complete CRC checks of79 ZIP members. This authoring packet preserves the exact
stderr and the original source lineage; it does not claim to have independently
recovered that full ZIP or rechecked the earlier solver/GCC outputs. The original
run failure is never relabelled as a successful campaign. Any future run belongs
to the new source identity and requires its own complete evidence.

## Source lineage and authoring checks

Fifteen complete generic I/O/data functions are byte-identical to the fixed
original graph collector3a7ff. The archive function changes only its schema.
The new measurement, process, result and orchestration functions are new
source; they are not presented as an unchanged HIA validator.

The current relation records six unique, complete literal corrections from
the failed59670-byte826b collector to the60005-byte972ee collector. Forward
and reverse text checks recover every byte in both directions. Exactly three
of36 top-level definition bodies change: C_observations, complete_output and
main. The other33 bodies remain complete and byte-identical; this includes
all measured-file/environment, subprocess, ledger, solver and finite-oracle
functions, as well as the15 original generic I/O definitions.

The earlier four complete runner regions and one workflow inverse remain
preserved in the original36b7 relation under history. Composing the new inverse
with that original relation recovers all90644 bytes of the3a7ff ancestor and
its original workflow. The f218 workflow, all27 sparse checkout paths, fixed
image/package versions, isolated invocation, action pins,35-minute limit,
always-upload and hidden-file preservation are unchanged by this correction.
The original039feb root review is retained solely as review of the old826b
source; it is not reused as qualification of the corrected source.

An initial frozen runner be304 and method contract e613 are retained as
unexecuted history. The final refinement disables Clang default configuration
for metadata and compilation, adds that flag to the measured descriptor and
clarifies scan/recheck bounds. The environment observation functions and all
original I/O remain unchanged. No source or fixture was executed to make this
refinement.

Only ordinary text/JSON/identity and literal-replacement operations were used
for the authored package. No Python AST/YAML/SMT parse, numeric fixture
enumeration, interpreter, solver, compiler, executable, CI or ref operation was
performed. Every delivered blob is created and then read back completely.

## Primary method references

The exact original Linux/SMT/C/compiler-language references remain the22-file
mathematical package. The new tool method additionally uses these primary
documents for its explicit interfaces:

- Debian trixie package pages for [Z3](https://packages.debian.org/trixie/amd64/z3),
  [cvc5](https://packages.debian.org/trixie/amd64/cvc5),
  [GCC14](https://packages.debian.org/trixie/amd64/gcc-14), and
  [Clang19](https://packages.debian.org/trixie/amd64/clang-19).
- [cvc5 1.1.2 options](https://cvc5.github.io/docs/cvc5-1.1.2/options.html)
  for its explicit language, incremental, print-success and version switches.
- [GCC14.2 overall options](https://gcc.gnu.org/onlinedocs/gcc-14.2.0/gcc/Overall-Options.html)
  for saved intermediates and verbose internal commands, and its
  [code-generation options](https://gcc.gnu.org/onlinedocs/gcc-14.2.0/gcc/Code-Gen-Options.html)
  for wrapping flags.
- [Clang19.1 command reference](https://releases.llvm.org/19.1.0/tools/clang/docs/ClangCommandLineReference.html)
  for --no-default-config and explicit wrapping, plus the
  [Clang driver guide](https://releases.llvm.org/19.1.0/tools/clang/docs/CommandGuide/clang.html)
  for saved intermediates.
- Z3Prover/z3 tag z3-4.13.3, src/shell/main.cpp,
  blob26325d3d0a2e6cee7edf8ff3c6c57a249b830823, for -smt2 and -version.

These sources establish documented interfaces. The current corrective revision
has no actual result. Earlier original outputs retain their own run and source
identity; they do not populate this revision's null toolchain/result slots or
change historical HIA qualification fields.
