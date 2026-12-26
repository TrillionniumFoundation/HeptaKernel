# Strict runtime103 QMP journal and stimulus readback

The runtime103 candidate now checks every retained QMP journal row before
qualifying its saved physical snapshots. The original runtime101 live driver,
candidate kernel bytes, compiler locks and stack policies are unchanged.

The earlier candidate reader collapsed response rows into an ID-indexed
dictionary. That erased duplicate replies, ignored errors and unmatched replies,
and checked memory/CPU/PIC responses by unordered membership. It also accepted
monitor-command prefixes rather than complete commands. These gaps could let
inconsistent saved observations pass the candidate binding layer.

## Current reader

tools/runtime103_qmp_binding.py accepts the synchronous request sequence
actually emitted by the original driver. Requests have consecutive integer IDs;
each has exactly one matching successful response. Asynchronous events remain
separate from responses. STOP, RESUME and SHUTDOWN events require corresponding
requests and cannot contradict an observed stopped interval. Unknown envelope
fields, overlapping requests, unmatched/duplicate replies, errors, ambiguous
event/reply objects, duplicate JSON members, nonfinite values and truncated
sessions are refused.

Monitor commands use exact complete grammar. Polling reads must have declared
addresses and word counts; the full returned address/value text is checked.
Every physical dump command has one unique recorded destination and successful
empty response. Loader prediction reads remain explicitly bound to their four
original receipts. Snapshot CPU, query-status, PIC and memory dumps belong to
one ordered stopped interval; timer snapshots cannot borrow one another's
otherwise valid responses. Rejected stop attempts are allowed only when the
driver resumes them.

The guest adapter also binds the selected case to its original syscall plan,
variant, syscall count, disk geometry, ELF refusal stimulus, module extent,
stat observation and timer idle state. It compares the complete syscall table
in the actual linked user ELF and the code installed into the disk ELF. A
self-consistent program for a different selected case is refused.

## Commands

The standalone runtime source gate now runs the protocol controls:

    python3 -I -S -B tests/test_runtime103_qmp_binding.py

Original retained artifacts may be checked without modifying their source
generation or rerunning guests:

    python3 -I -S -B tests/test_runtime103_qmp_binding.py \
      --original-guest-report /absolute/original-runtime103-guest/report.json \
      --output /absolute/fresh/strict-readback.json

That mode rehashes the complete original artifact inventory before and after
readback, preserves the original report, and returns a separate qualification
record. It does not claim that the old report was produced by the new reader.

The complete original34 cohort has 1,821 QMP requests, 76 recorded events,
38 stopped snapshots and 506 physical dump commands. The new controls exercise
malformed/error/duplicate/unmatched responses, event confusion, injected command
suffixes, incorrect physical results, unrecorded dumps and cross-snapshot
substitution. Four additional actual retained-stimulus mutations cover variant,
syscall count, process-stat observation and timer delay.

## Scope

This layer qualifies the retained decoded journal and its file/command/stimulus
bindings. The original live driver parses each wire message before recording
the dictionary. Raw-wire duplicate JSON members or whitespace already discarded
by that original parser cannot be reconstructed from the retained journal.
Future raw-wire qualification needs an explicitly retained raw transport record.

Saved replay adds zero guest, compiler or native calls. It does not rerun the
whole runtime observer, replace the remaining stack mutation cohorts or
83-target matrix, establish a managed candidate cache, select runtime103 as
the default, or close whole-Linux acceptance.
