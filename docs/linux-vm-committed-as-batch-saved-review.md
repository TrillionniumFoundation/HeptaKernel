# Independent saved-data review for committed-as batch sizing

This package is an inactive source draft. It contains no observed saved-data PASS, new model invocation or compiled result. The entry is tools/review_linux_vm_committed_as_batch_saved.py.in. Its ACTUAL_PINS value is None, so it refuses before reading any source or evidence file, constructing arithmetic cases or creating an output directory.

The purpose is to independently check a future complete saved transcript from the existing batch source-model campaign. The original source, original model, original campaign and original CI collector remain unchanged. The reviewer reads their complete bytes for attribution; it never imports or calls them.

## Fixed originals

| Role | Exact Git blob |
| --- | --- |
| Batch HIA source | ef5b80a8861c05dd3da110f24e3698f73291370f |
| Batch ABI | fee55e93d13d4cc925b67927df5a7eb27d45e4b6 |
| Original campaign | 4e8e6d1eaf3ec6a62a23c43cf36fa96c31f7f236 |
| Original source-model core, read only | 17640f77dd5ccaeb1a67042ca2006145cf1b286d |
| Campaign independent source review | 9df3bc41e661ce4d1e00d7549b977e9c89591ee5 |
| Original CI collector | c239fb920094138bae96b171faecd22867789e1f |
| Original workflow | 3278ab163ddb80e3a59b1710ecfdbd1c9634faf6 |
| Earlier saved-data framework | 8dd8c67cede34f057937e879c084fe6b288ee06b |

The new complete candidate is b225a7d3ad6d6a406922f19eeb0ee261bc632ff5: 73,883 bytes, SHA256 9b72b702924ac660ccfecd55a1cf53a748d01be5e7cf52265c04fc5eff231833. It has not been parsed with Python AST or executed.

The exact original source closure has 20 files and 589,747 bytes. Seventeen of those files belong to the model, including its unchanged driver; the remaining three are the campaign peer review, original CI collector and original workflow. Every complete file was fetched by its Git blob and matched by length, SHA256 and Git object identity. The reviewer itself is separately read and attributed when a future bound invocation occurs.

## Independent numerical check

The only public source export consumes a 24-byte observation and an 8-byte output. These are ordinary saved byte arrays. Its input words contain policy, RAM pages and the CPU count bit pattern.

A malformed input or output length has status 1. It must leave all payload and guard bytes unchanged and perform no byte access. An exact shape first reads the count word at offset 16. The low 32 bits must be between 1 and INT_MAX; zero and sign-bit-set values have status 2, with only that word read and no output write.

For an admitted count, the reviewer calculates the result directly:

1. Divide the full RAM word by the positive low-32-bit count using Python integer division.
2. Divide that quotient by 256 when the policy low 32 bits equal 2; otherwise divide it by 4.
3. Cap the memory result at INT_MAX.
4. Double the count modulo 32 bits and interpret it as signed 32-bit. Take the maximum of this value and 32.
5. Take the maximum of the memory and CPU terms and encode it as one zero-extended 64-bit result.

This numerical oracle does not implement the HIA bit-at-a-time division loop. Policy and count upper halves remain ignored exactly as the fixed snapshot contract specifies. Synthetic positive-int32 count cases describe arithmetic on input bits; they do not establish the number of online or present CPUs in a real kernel.

## Complete access and preservation checks

The expected successful input word order is 16, then 0, then 8, followed by exactly eight output-byte writes. Each word read is expanded into its eight little-endian byte events. The expected original access hash includes the allocation labels, 32-byte guard offset and the actual byte values.

The saved input and output allocations are compared in full, including both guards, payload spans, payload bytes and allocation identities. Refusal requires a completely unchanged output. The input is always read only. The three alias records use the original same-start, one-byte-tail and one-byte-head geometries in their entire 256-byte allocation; each is a pre-entry contract refusal with no source entry, return, step or byte event. These are kept separate from ordinary returned cases.

The finite pure fixture recipe is copied from the exact original enumerate_cases text with five explicit literal substitutions. Its case names, branches, seed, arithmetic generation order and limits remain unchanged. No original fixture module or driver module is imported. The recipe is not enumerated in this preparation, and no actual ordinary case total is guessed.

## Saved counter algebra

The reviewer also checks the saved original receipt rather than treating a recorded PASS flag as sufficient. The original limits remain 2,000,000 steps, call depth 32 and at most 3,000 ordinary cases. The fixed HIA source has five functions, 31 blocks, 119 statements and six local call sites.

The original core's tick convention is checked as function entries plus twice block entries plus body-operation counts. Closed call counts equal function entries minus the one public entry. Saved function, block, branch and byte roles must agree with the independently derived numerical decision.

| Path | Function entries | Block visits | Body operations | Steps | Maximum depth |
| --- | ---: | ---: | ---: | ---: | ---: |
| Shape refusal | 1 | 2 | 8 | 13 | 1 |
| Count refusal | 2 | 22 | 116 | 162 | 2 |
| Success | 7 | 282 | 1076 plus optional terms | 1647 plus optional terms | 3 |

For success, the optional term is int(capped) + int(minimum) + 3 * popcount(RAM // count). The quotient is obtained with direct integer division. The fixed divider has 65 loop visits, 64 consume visits and one reduction for each set quotient bit. Public, calculation, divider and four word-helper block counts sum to 282.

These are finite source-specific arithmetic checks on saved observations. They do not parse HIA, dispatch instructions, execute another source interpreter or qualify a new language validator. The saved ordered-access hash is also an observation from the original model, not a new physical memory-access measurement.

## Original evidence and raw-byte custody

A later reviewed descriptor must pin a completed successful original run, job, source commit, attempt, reviewed workflow and exact ordinary case count. It must supply six original files: run/jobs/artifacts API responses, the full job log, the original archive manifest and the strict base64 transport of the complete inner archive.

The four original log exports must recover the exact inner archive, manifest and two original reports. The archive reader accepts a single bounded gzip member with valid CRC/ISIZE and exactly 47 expected ordinary USTAR members:

| Original file group | Count |
| --- | ---: |
| Model files, including its 17 input snapshots | 22 |
| CI source snapshots | 20 |
| Original stdout and stderr | 2 |
| Original invocation-start and result records | 2 |
| CI receipt | 1 |
| Total | 47 |

All member names, complete bytes, modes and identities are checked. Both original reports must equal the corresponding log-exported and archived byte strings. The original trace gzip, every indexed JSONL row and whole attempt ledger are retained and checked in order. The reviewer does not serialize a replacement original report or trace.

The whole guarded rows are compared with the independent mathematical recipe and the exact original receipt relations. Recomputed phases, decisions, statuses, allocation-byte counts, maxima and attempt counts must equal both the original report and the bound actual descriptor. The outer Actions ZIP is identified by official API metadata only; this reader does not claim to have acquired or independently hashed that outer ZIP.

## Derived output and failure handling

A future successful review writes two new files: checked-records.jsonl and report.json. The success schema is heptakernel.linux-vm-committed-as-batch-saved-data-review.v1 with status SAVED_DATA_NUMERIC_REVIEW_PASS. The exact original model report identity is named original_model_receipt; the original CI report is original_CI_receipt.

The copied framework retains exclusive file creation, complete input/output readback and BaseException failure cleanup. An unverified new PASS is removed before fallible secondary failure inventory or output. Errors during final printing remain inside that failure closure. The original evidence tree is never rewritten. Cleanup failures are recorded rather than described as guaranteed deletion.

The source relation preserves all 23 full literal patches and their complete inverse to the 76,272-byte earlier framework. Twenty-three complete original definitions remain byte-identical. The pure batch fixture transformation is separately recorded with exact forward and reverse text identities. Three interim source fragments were durably saved during authoring; they are recovery fragments, not runnable or qualified candidates.

## Current boundary and next step

Only text authoring, full-byte source reads, generic hashing and literal source comparisons have occurred. Python AST, fixture enumeration, reviewer execution, original HIA parser/model calls, compiler, linker, native subject, library, provider, guest and CI execution are all zero for this package.

A peer must review the full new source and its fixed inputs. Real successful model evidence must then be acquired without rerunning the campaign or rewriting its results, and a later source revision must bind only those exact actual identities. Any positive saved-data result will remain finite transcript qualification. It cannot establish live SMP state, synchronized input observations, global committed-as batch publication, per-CPU accounting, runtime activation or full Linux completion.
