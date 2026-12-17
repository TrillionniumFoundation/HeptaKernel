# Shared VM seed: bounded source-model evidence

The completed qualification is **model-02**, using the unchanged seed source
`55575752a972bad512dfb0aec52dc80260ca6d60`, unchanged Python HIA interpreter
`17640f77dd5ccaeb1a67042ca2006145cf1b286d`, and driver
`f19825580a47f42a6aa53c5881751368df8e681f`.

It recorded **2,486 attempts: 2,483 source entries with ordinary
returns and 3 caller-contract refusals before source entry**.
The outer process receipt records exit code 0. These are Python
interpretations of the original bounded data source. No emitted native
object, project native library, compiler, prelink entry, initializer,
publication provider, zeroing provider, privileged path or guest was invoked.

## What was checked

The independent oracle uses ordinary Python integers and ELF field decoding.
It does not call the interpreted source to obtain expected values. The
campaign includes:

- All 64 single-bit changes in every one of the 32 original configuration
  words, plus complete numeric and contiguous-envelope boundaries.
- Both mandatory zero intervals, including their endpoints and the
  publication, brk, receipt, book and table boundaries inside them.
- Every bit of the full-width address ceiling, its inclusive endpoints,
  unaligned values, zero, maximum u64 and a byte-limit/address-unit contrast.
- Whole-image ELF admission and fixed-layout refusals; file size versus BSS
  memory size; entry, alignment, overlap and program-header boundaries.
- Full allocation comparisons on every ordinary result, with immutable-image
  checks and guards. All ordinary refusals perform zero stores.
- Three overlapping mutable-view caller-contract refusals, before any HIA
  function entry. These are model caller checks; the source ABI does not
  acquire a native runtime alias check from this result.
- Four persistent steps on one owner bytearray: first seed succeeds, a repeat
  refuses v2 configuration, a short image refuses shape first, and a repeat
  with an invalid ceiling still refuses configuration first.

The exact admission order remains shape128, configuration129, nonempty130,
original ELF admission, fixed header64, fixed layout65, ceiling131, then
success0. Original ELF short-image code1 is unreachable through this public
entry because its minimum176-byte shape check runs first.

The model-02 return distribution is:

| Return status | Cases |
|---:|---:|
| 0 | 105 |
| 2 | 5 |
| 3 | 13 |
| 4 | 10 |
| 5 | 12 |
| 6 | 5 |
| 7 | 5 |
| 8 | 2 |
| 9 | 9 |
| 10 | 55 |
| 11 | 10 |
| 12 | 1 |
| 13 | 1 |
| 64 | 4 |
| 65 | 17 |
| 128 | 15 |
| 129 | 2,099 |
| 130 | 62 |
| 131 | 53 |

## Complete writes and magic ordering

Every one of the 105 successes writes exactly 15 complete words,
120 distinct bytes, once per byte. The complete write set is
`[0,16)`, `[184,248)`, and `[1168,1208)`. Each of the
12,600 observed byte stores is retained in its case receipt.

A read-only Python profile callback observes the unchanged interpreter's
`access_event` frame. It neither replaces interpreter operations nor
mutates its methods. Its complete read/write event hash must equal the
original interpreter's hash. The ordered write list must match the
independent byte oracle, ending with version2 at8 and the eight bytes of
`HKVMC002` at0. This establishes the interpreted byte-write order; it
does not establish atomic publication or concurrent-reader safety.

The accepted code and data ranges come from the complete image's actual
`p_vaddr` and `p_memsz` fields. Changing admitted `p_filesz` without
changing those memory fields does not move the initial break. The ceiling
remains an absolute address, not an RLIMIT_DATA byte count or an
infinity-aware resource-limit value.

## Full raw-byte evidence

Each case references complete before/after allocations. Their original raw
bytes are stored losslessly as content-addressed gzip files with raw and
compressed size, SHA256 and Git-blob identities. This is not a Boolean-only
preservation transcript. The case stream is sequential JSONL gzip; the
attempt ledger is saved before each model invocation.

After the run, a separate replay reads the full saved allocations, checks
the exact deterministic case inventory, re-evaluates the independent
oracle, and verifies statuses, all bytes, guards, write order, persistent
continuity and the complete attempt projection. Replay makes zero HIA
calls. All 16 pinned source inputs, the driver, source review and the
entire artifact directory are reread before the final receipt is accepted.

Model-02 compared 183,850,105 complete allocation bytes and
20,708,153 immutable-image bytes. Its largest individual execution
used 533,239 interpreter steps and call depth 5, within
the unchanged interpreter bounds.

The qualified archive contains the original report, trace, ledger, complete
raw-root files, exact input snapshots, outer invocation/exit receipts and
original stdout/stderr bytes. Base64 transfer documents preserve the ZIP
without parsing or rewriting the original u64 JSON records. All archive
members and the full remote transfer bytes were read back.

## The interrupted first run remains separate

Model-01 was interrupted during an earlier handoff. It has no final report
or captured process exit code, and its original gzip stream lacks its final
trailer. The original files are retained unchanged.

A read-only recovery found 2,301 complete saved source returns and 2,302
persisted call intents. The final intent, `ELF/ident/12`, has no durable
entry/return observation; it is not silently counted as a completed call.
The complete 2,301-row prefix and all of its referenced allocations were
verified and archived separately. It is not a complete qualification.

Model-02 started from fresh output storage and reran the same frozen driver
and inputs. Its 2,483 completed source calls are attributed only to that
run. Across both records, 4,784 completed source returns are durable; there
is one additional unresolved model-01 intent. The preparation stage loaded
no interpreter and executed no HIA entry.

## Review and usage

Independent source/driver review
`e5c928c9839e62e6974ebdac6b9ff969fc818120` found no blocking issue and
checked the original source, oracle, full prepared fixtures, write-order
observer, raw-byte replay and failure-receipt cleanup without running the
model. The older seed source review is
`c90e3a2cad7c755b21633da6f9e91b5b2bc42b1d`.

Use `--mode prepare` for fixture-only work, or `--mode model` for the
bounded source-model campaign, with `--source-root`, `--source-review`
and a fresh `--output` directory. The frozen driver's opening docstring
mentions an obsolete `--prepare-only` spelling; its real argparse
interface and the original qualification command use `--mode prepare`.
The executed driver bytes have not been relabeled to hide that minor
documentation discrepancy.

## Remaining boundary

Seed success prepares v2 configuration and initializer input ranges only.
Publication128, brk64, both books, global mapping epoch and heap-live state
remain uninitialized. The included arbitrary-data examples in the excluded
PMM/pool/claim regions deliberately show that seed success does not validate
those owners or authorize a physical effect.

Numeric configuration fields do not authenticate an actual allocation or
the fetched image. The real boot binding, same-image authority, original
initializer/provider effects, physical zeroing/publication, full caller
stacks, syscall12 route, process/MM policy and lifecycle are separate
requirements. This source-model evidence does not activate the runtime,
upgrade syscall coverage or close full Linux acceptance; that status stays
**HOLD**.
