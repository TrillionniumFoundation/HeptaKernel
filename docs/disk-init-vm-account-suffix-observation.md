# One saved boot101 suffix observation

This source-only module prepares a single read-only GNU objdump observation of a future admitted 101-object boot image. The frozen source is 93b04a06ce45bc9766578795935d6aa3e233324c (43030 bytes). Its actual binding remains `None`. The package contains no actual objdump, external stack, IRQ or guest result.

## Entry and exact inputs

```python
observe_saved_suffix(
    savedfiles, originalhelpers, context_module, sourcefiles,
    output_directory, *, global_budget
)
```

The enclosing reviewed loader constructs the six original helper namespaces and the actual bound caller-context namespace. The observer verifies their complete source bytes and the exact bound context identity. Source hashes alongside arbitrary callables do not authenticate those callables; namespace construction and the budget callback remain explicit enclosing responsibilities.

The context binding contains the same seven original identities: parent report, whole-link binding, runtime binding, object admission, ELF64, ELF32 and assembler object. All 167 original run files are supplied as complete bytes plus canonical absolute paths. The unchanged context checks the complete parent inventory, original modes, 23 source snapshots, 12 original process receipts and 24 saved ledger events. It repeats the original whole object/image/runtime byte checks and returns the original 100 native objects, 101 total objects, 112 exports, 96 typed imports and 136 CALL relocations.

The observer calls this context exactly once before starting its tool. It passes that same returned context to its caller. It never invokes an Analyzer or original prove function.

Nine source roles are mandatory: observer, bound context, six original helpers and the final ac43 output contract. Every additional enclosing source is also passed in `sourcefiles`. Each role is snapshotted in full. Aliased input roles count once only when they refer to the identical canonical physical path with identical bytes and mode; each new snapshot is a separate physical copy. A source map of 46 roles produces 57 successful output files, or 58 if a separate late failure receipt is needed. The generic limit allows at most 84 source roles, preserving the original 96-member cap including that failure reserve.

## Exact command and bytes

The only process call is the original fixed binary at:

```text
/usr/bin/x86_64-linux-gnu-objdump
```

Its full identity is 396,336 bytes, SHA256 `96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f`, Git blob `adf9d6cfa9d6d590a505ed5f842327a0b0a90209`. Full before and after snapshots and original mode equality are required. This binary identity alone does not establish the dynamic loader or shared-library execution closure. The enclosing measured environment must supply that evidence.

The command has exactly thirteen arguments:

```text
objdump -D -z -w -b binary -m i386:x86-64 -M intel --insn-width=16 --adjust-vma=<long64> <absolute suffix.bin>
```

The actual first argument is the fixed absolute tool path above. The adjustment address is the canonical decimal value of the admitted `long64` symbol. The environment contains exactly empty `PATH` and `LC_ALL=C`; no shell is used. The original child deadline is 60 seconds.

The input is the complete immutable slice from `long64` to the end of the actual ELF64 `.text` section. The original 32-bit `_start..long64` bootstrap remains excluded and was already checked byte-for-byte by the original context. The input file is read again immediately before and after the process.

The observer retains stdout and stderr as raw bytes. It does not parse instructions or assign stack effects. The separately reviewed ROOT core consumes those bytes. Its whole `verify_observation` definition is identical in original2fcf and guarded6d996; the complete definition and original21dc decoder are included in the source relation.

## Process and failure custody

There is one `Popen` call site and no retry. It starts a new session, records the actual PID/session and exact invocation, and drains both binary pipes through a selector. The process record is owned by the outer function, so an exceptional return cannot discard an already observed process start.

On a timeout or unfinished-process failure, cleanup signals only that newly created process group and waits for the actual terminal state. The additional ten-second wait is a bounded reap after termination, not extra subject runtime. A normally reaped process is not signalled again. No second process is started.

The pipe reader checks the original 64 MiB member bound and complete physical budget before retaining each chunk. Both EOFs, actual exit zero, complete capture, no cleanup error and empty stderr are necessary for a successful observation. When a limit makes complete capture impossible, the retained prefix and the first rejected chunk identity are recorded explicitly. Such an attempt remains a failure.

The fresh output tree retains:

- Every complete supplied source snapshot.
- Tool bytes before and after the attempt.
- The complete admitted context receipt and suffix.
- Attempt intent, invocation start, observed spawn, and actual terminal result.
- Original stdout and stderr, including failed-command streams.
- The final consumer report, or a separately retained immutable failure receipt when final publication fails.

No existing attempt directory is reset or overwritten. Admission errors before a fresh attempt create no process; later storage or capture failures cannot claim successful custody. A report already saved is never silently replaced by a later error report.

## One physical budget

The mandatory callback has this interface:

```python
global_budget(pending_bytes=0, external_files=())
```

The observer calls it before every physical write, including stream chunks and failure receipts, and after saved writes and final readback. The pending charge includes imminent bytes and, during pipe capture, 4 MiB of receipt space plus the 396,336-byte final tool snapshot.

The enclosing callback must inspect all task, checkout and setup roots on every call and include the original system tool if outside those roots. It counts current regular file sizes by canonical physical path. Distinct copies remain distinct charges even if their SHA256 values match. It cannot reset the cap per archive or per group. Full identity/mode inventories are checked at phase boundaries; the observer also rereads all its complete original inputs.

The unchanged limits are 128 MiB for all retained physical bytes, 64 MiB per file, 96 observation members and 24 MiB for enclosing log exports. This observer emits no FILE/PART data and consumes zero export bytes. Its metadata receipts have a further 1 MiB bound. The author has not promoted any static lower bound to an actual budget pass.

## Consumer contract

A successful return contains the same admitted context, the complete inventory and final physical budget, and these four raw payloads:

| Key | Original file |
|---|---|
| report | report.json |
| stdout | objdump.stdout |
| stderr | objdump.stderr |
| suffix | suffix.bin |

The report schema is `heptakernel.vm-account-boot101-suffix-observation.v1`. It records exact image/text/suffix/tool/stream identities, the original thirteen argv, environment, timeout and exit result. Scope fields retain zero compiler, linker, Analyzer, native and guest entries. Runtime activation and full integrated stack proof remain false.

The future actual-bound alias must preserve this original unbound source and change only its complete `ACTUAL_BINDING` literal after the seven-file image context has real independent evidence. The observer does not manufacture those identities or decide when the external stack proof may run.

## Validation performed for this source package

All fourteen fixed text references were fully fetched and hashed: 493,872 bytes. The source has fifteen top-level functions and one process call site. A syntax-only Python AST parse completed successfully. No candidate import, function call, objdump, compiler, linker, Analyzer, prove function, native entry or guest execution occurred while preparing this package. The source relation describes the new observation wrapper honestly and does not claim a whole-file inverse to an unrelated older observer.

## Preserved source revision

ROOT found that an output directory outside the three enclosing budget roots could let two different partial sums pass. The revised observer changes only the complete `budget` function: output must be strictly under the real canonical task root; every local output and every external input must occur in the callback's complete inventory with exact byte count and mode. It also checks the whole inventory sum, file count, pending bytes plus reserve, exact total, and unchanged 128 MiB limit. All other fourteen functions and the process sequence remain byte-identical. The relation includes the complete forward and inverse function replacement. The earlier 3fa5 source and all original metadata remain under explicit history paths. Both editions had syntax-only parses; neither was executed.
