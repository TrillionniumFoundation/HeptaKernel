# Rolling-clock source and integer static observation

The fixed `d73adbc8b6239d205ca932b560ebe4fe77cfc086` checker completed its single authorized first invocation. The original outer initial record is `22e4aa`, session `29145`; polling that same session returned `3f2b56` with exit code 0. Complete stdout is 496 bytes and stderr is empty. The output directory contains only `rolling-clock-static.json`; no failure marker exists.

The report is preserved without editing: 330,894 bytes, Git blob `2fcdd54b30ee07eabd2fccee9994fa942aebfc77`, SHA-256 `ef1778b9c858ceb76c422d440c90babc87c99a355e22552d502ca0524f72310d`. Its status is `FIXED_ROLLING_SOURCE_AND_INTEGER_STATIC_CHECKS_PASS`.

## What was checked

The new source/integer method confirms 28 complete functions, including four changed functions and 24 byte-preserved functions, 189 typed call relationships, 35 phi edges in changed functions, and both directions of the complete source derivation. Its derivation consumes the explicitly recorded 16 quota-to-capacity renamings before the 26 subsequent edits.

The bounded integer data covers every capacity from 1 through 512 and all 131,328 capacity/slot pairs, 7,158 selected epoch/capacity pairs, 1,536 retained-window checks, and 42 deadline cases. Twelve local source refusal controls were rejected by their intended structural or arithmetic checks. The full report preserves the individual observations and arithmetic arguments. These source/integer checks do not interpret or execute the HIA.

The active sampling condition remains strict: an observation with deadline `A + T` requires `A + T < L`. Reaching `E == L` moves the preserved interrupt path to terminal phase 3, where the preserved sampler does not return a normal active clock value. The independent one-million-read counters and all device, interrupt, ownership, and physical-memory preconditions remain unchanged.

## Original invocation and file custody

The command and exec options are exactly the frozen `292a02d33e24abeaf3befdd9efec78ecacc6c2b4` recipe, authorized by gate `251e62ee4aa8f6509894c8d115f4f48492cf846b`. The command clears the inherited environment, uses Node's 128 MiB old-space limit and an outer 30-second TERM deadline with five seconds of kill grace. No syntax-check invocation was added.

A new plain-file capture was used before and after this invocation. Original preflight `bf84bb` and postflight `d8da15` both exited 0. All 13 fixed data files and four host executable files have complete matching hashes and exact stable stat values before and after; the host files were read only as data. The preflight found the result directory and both stream paths absent. Nanosecond and inode fields remain decimal strings; atime is deliberately excluded.

The method separately records 12 complete before/after reads covering its ten fixed source inputs, manifest, and method. These saved receipts were connected to the outer capture by full identity and stable stat. The recipe is the thirteenth outer data file. All thirteen data files are regular, single-link, nonsymlink files with mode 0600. The actual stdout and stderr modes are 0644; they are not represented as 0600 inputs. The report is 0600.

`original-execution.json` retains the complete initial/poll/terminal records, full command options, complete streams, both whole-file captures, and the two new preservation reads. The complete report read `e548fb` returned the same original bytes. The new metadata-only binding joins saved receipts without calling the checker again. Every published leaf was read back from Git in full.

## Qualification boundary

There was one new source/integer checker invocation and no automatic retry. HIA interpretation, HIA compilation, old project-method execution, native execution, device access, guest execution, and ref writes are all zero for this observation. This packet establishes the declared finite source/data checks only. It does not establish machine semantics, concurrent reader safety, physical device behavior, scheduler liveness, default-caller adoption, or whole-kernel/Linux acceptance. The existing source, preparation, and independent source-review packets remain separate immutable evidence.
