# Opt-in provenance v2 decoder IO experiment

This increment adds `DecoderReadEpoch` in
`tests/current102_provenance_v2_decoder_io.py`. It permits the reviewed IO made by
the unchanged `check_disk_init_boot_stack.decode` and its exact CPython/Linux
subprocess implementation. The published `ReadEpoch`, `verify_image`, the 27
original provenance nodes, production image builders and default runtime routes
are unchanged. **Full-image differential qualification and Linux acceptance remain
HOLD.**

The repository source cohort for the current-reader experiment is
`9e737c69646258a067da6d4e73445a0e1be1d5a1`. Its published 24-reader migration is
used verbatim. The prototype author, source contract, all 28 derived units and
the original 33 pins were not re-authored for this IO change.

## Why a separate IO adapter is necessary

The original epoch rejects integer-descriptor opens. A real unchanged decoder
invocation reaches CPython's creation of the `Popen` stdout/stderr wrappers, whose
`io.open` arguments are fresh integer descriptors. Cleanup also needs the exact
new temporary directory's read-only descriptor. Neither operation is an ordinary
complete `Path.read_bytes` or `Path.read_text` input read.

This adapter recognizes those specific operations in the original call chain.
FIFO type, read flags or a descriptor number alone never authorize a read. It does
not replace the decoder, patch `subprocess`, intercept all process IO or grant an
unqualified node a private binder capability.

## Bound execution and source identities

The complete decoder, `subprocess`, `tempfile`, `shutil` and `contextlib` source
files must match the enumerated byte lengths and SHA-256 identities. The actual
live functions must equal the compile-only code for explicit source locators.
Each locator contains a fixed qualname and definition/decorator line; this
distinguishes CPython's repeated platform-specific method names. The locator does
not come from mutable metadata on the live function being checked.

The existing finite function list covers `decode`, eleven subprocess functions,
three `TemporaryDirectory` functions, two `shutil` functions and
`contextlib.contextmanager`. Construction verifies each function's exact owning
namespace and that its globals are the corresponding module dictionary. Owning
class links and function descriptors remain identity-bound during the invocation.
The current successful epoch records **31 namespace bindings**. The contextmanager
wrapper is separately matched to its exact compiled definition and wrapped
function closure.

The new helper, the published base runtime and the explicit-format spool are also
bound to their complete files. Compile-only definitions are matched to unique
top-level/class AST locators and definition lines. Every declared source function
and class must appear in the live namespace. Matching any code object somewhere
in the same file is insufficient. Literal policy tables, wrappers, function code
objects and namespace locations remain checked while the epoch is active.

These checks close four observed source-admission gaps: old live code being
labelled with changed disk source; substitution of another method's code from the
same file; the equivalent substitution among already enumerated stdlib methods;
and replacement of an enumerated namespace function after construction. The
implementation remains limited to the reviewed functions and source modules.

## Per-invocation IO obligations

| Boundary | Required evidence and behavior |
| --- | --- |
| Decoder input | The exact text bytes and address belong to this actual decoder call. The tool must already have a complete input read in the same epoch. |
| Process admission | The original decoder reaches the exact original `subprocess.run` and `Popen` chain, with the observed argv, kwargs, executable and current thread. |
| Pipe creation | The exact `_get_handles` call creates the two output pipes and execution-error pipe. Device/inode, direction, flags and close-on-exec state are bound to that `Popen` object. |
| Descriptor wrapping | Only that object's fresh stdout/stderr read endpoints can be wrapped once by the exact original constructor. Old, duplicated and reused descriptor identities are refused. |
| Pipe reads | Reads must occur at the reviewed execution-error or communication call sites and still reference that object's original open channels. |
| Successful completion | Original return status and exception semantics are preserved. Successful channels reach EOF, and retained complete bytes reproduce the original decoded stdout/stderr strings. |
| Temporary files | The complete written decoder text and the precise new directory identity are checked. Cleanup admission is limited to that directory and the reviewed `shutil` call site. |
| End of epoch | Every registered source, tool, ELF and receipt is completely reread. Source identities and capabilities cannot be carried into another invocation. |
| Failure and exit | Caught observer failures poison the epoch. Failed or interrupted calls cannot finish successfully. Only still-identical owned descriptors are closed; owned children are reaped and capability records are cleared. |

There is no cross-call PASS cache. A new invocation reads new bytes and creates
new pipe capabilities. The base source/receipt/ELF validation rules are retained;
this adapter supplies an additional reviewed reader path rather than replacing
their checks.

## Recorded experiments

The archive preserves each source cohort separately. Earlier successful controls
are not relabelled as executions of the final source.

| Cohort | Actual retained result | Helper after the change |
| --- | --- | --- |
| Whole-file versus live-code binding | 14 independent before/after workers; normal ELF decoding and six observed source/code/binding substitutions | 28,817 bytes, SHA-256 `00ad6b09fc96cd96e52527f3e000d6f0bd4812f02eb388c4729344d6e2df7f80` |
| Own-function AST locator | 4 independent workers; same-file method substitution accepted before and rejected after, with normal real decoding | 30,523 bytes, SHA-256 `e287ca0ce631f185e0a686f35af17d3b40bd657d7c1fc77edb4ce705e806d369` |
| Enumerated stdlib locators | 6 independent workers; stdlib and contextmanager same-file substitutions refused after the change | 32,063 bytes, SHA-256 `cf287d9043cc861afef41783c7895ed6c86ea027ea5614d967299408efd054d5` |
| Enumerated namespace/globals binding | 6 independent workers; copied globals and after-construction `Popen._wait` replacement refused after the change | 33,551 bytes, SHA-256 `bd7693a0615f3797672d2f772faf793e4a7e0f50ff4be03629caf2aedd263ab2` |
| Current source reader campaign | 14 tests passed on that final 33,551-byte helper | Exact published 24-reader source cohort |

The current campaign loaded **238 original private Python modules and 28 derived
source units**. It called all **24 real original `read_preserved_runtime`
functions 72 times**: 48 successful reads before/after actual decoding and 24
wrong-SHA receipts rejected by the original assertions. Each reader executed its
own unchanged function, and repeated reads produced new parsed objects.

Those receipt files are deliberately small **synthetic IO fixtures**. Their object
lists do not describe compiled kernel objects. Passing their reader assertions
does not qualify a provenance node or a native build.

The same successful epoch performed real GNU `objdump` calls on ET_REL64,
ET_EXEC64 and an ELF32 conversion of the same small x86-64 text. The unchanged
decoder processed the bytes; the fixture instructions were not executed. Its
record contains 307 input files, 18,999,135 complete input bytes, 372 observed
complete reads and 307 final complete rereads. A separate campaign-level check
reread all 274 bound source files. The outer recorder found all 337 candidate
source/input files unchanged. These are component counters, not full-image
performance measurements.

The remaining controls exercised pre-existing and duplicate descriptors, FIFO
number reuse, unknown subprocesses, unread or changed tools, a real nonzero
objdump result, an observer interruption after real child launch, source/ELF
mutation, sealed object aliases, private scratch reads and fresh-call isolation.
The original 60-second timeout branch is source-reviewed but **was not executed**.

The first current-source attempt failed in class preparation because two original
ASM inputs read by an imported author were absent. It ran zero tests. That raw
failure is retained; both inputs were then fetched by their exact published Git
blob identities before the separately recorded successful attempt.

## Evidence and historical limits

`validation/current102-provenance-v2-decoder-io-20261222/raw-evidence.tar.xz`
contains the complete retained per-case records, the current source closure,
before/after source variants, fixtures, fixture tools, reviewed stdlib files and
the successful decoded channels. Its manifest records complete member hashes,
lengths, modes and original paths. Absolute paths inside old receipts are not
rewritten. The archive is reread completely and every original packaging input
is reread afterward.

A prior environment reset lost the original pre-reset decoder-gap/13-test raw
records. The old helper and test source were recovered exactly against separately
retained hashes; the missing raw records were not reconstructed or counted as new
evidence. The included reset index describes that earlier point in time. The
14/4/6/6 worker cohorts and the current 14-test campaign are fresh retained data.

Historical component summaries containing
`original_decoder_or_stdlib_modified: false` refer to unchanged **disk source**.
Their negative controls intentionally replace code or namespace objects in an
isolated worker's memory. The newest namespace summary names the disk-source and
process-memory facts separately.

## Reproduction and remaining qualification

On the exact reviewed CPython/Linux source cohort with GNU binutils available:

```sh
python3 -I -S -B tools/author_current102_provenance_v2.py --check
python3 -I -S -B tests/test_current102_provenance_v2_decoder_io.py \
  --evidence build/provenance-v2-decoder-io-fresh
```

Use a fresh evidence directory. A different stdlib source revision is refused;
there is no flag to bypass its source identities. The four before/after drivers
are retained alongside the main test and accept explicit source roots from the
archive's component-source directories.

No test in this increment executes a full original 101/102/103 image verifier,
qualifies the complete 27-node graph, performs full-image differential comparison,
runs an HIA compiler/bootstrap or boots a guest. Before any production integration,
the original strict verifier and this opt-in path still need an actual equivalent
complete-image campaign, including all ELF text/relocation/metadata/observer,
physical and stack obligations. No elapsed-time or RSS improvement is claimed.

Observation remains limited to the reviewed Path reader returns and the current
thread's reviewed Python/audit/profile events. Existing file-object reads,
unobserved low-level IO, mmap outside those hooks and arbitrary foreign-thread
activity are not globally intercepted. This is a bounded provenance experiment,
not a process sandbox or a claim about every possible Python IO path.
