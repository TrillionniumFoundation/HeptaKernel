# Clocksource delta and five-leaf developer integration

This revision adds the published supplied-value clocksource delta leaf to the
ordinary Linux time adapter and gives five previously separate source suites
normal Make and push/PR workflow routes. It does not change the source, ABI,
reference, corpus, interpreter, or author of any leaf.

## Current source and preserved ancestors

The candidate native adapter is 115c9e277ea5955e5e4f543a229530b25d4eaf03.
Four explicit changes add the clocksource registry entry, its corpus adapter,
a four-file author-data reader, and one source-discovery call. The complete
file reverses exactly to the three-leaf adapter
5ac8c33b60b2685c8d5c82cca8d61e1be58ab277. All 37 pre-existing complete
functions other than source_paths remain byte-identical. The previous
source_paths differs only by the new reader call before its local AST walk.

The static validator remains the complete original
8ee2dcae191015a71a8301a4559e853da09a16a6. No gate, compiler lock,
metadata format, ELF admission, linked text check, stack analyzer, or stack
policy is expanded.

Clocksource delta exports one function with four u64 parameters, a complete
u64 return, zero effects, no buffers, no state, and no imports. Its expected
ordinary composition is one object, one ABI record, no relocations, one
export, and 352 metadata bytes. These are source contract assertions until a
separate actual compiled cohort exists.

The independent adapter forwards selected_cases() and expected(case) directly
to the original published corpus and mathematical reference. It preserves
all 19,900 original rows, labels, order, four raw argument words, and the
scalar output_index=None contract. A result with bit 63 set is data, not an
error or a bool.

## Explicit source dependencies

The clock author uses twelve complete data pins: eight fixed Linux source
files and the same four non-Linux source-data files already bound for
ktime_set/ktime_add_safe. The new reader checks each non-Linux file's complete
bytes, SHA256, Git identity, mode, canonical relative path, and regular-file
status. Unrelated components return an empty set without reading those files.
The existing Linux-lock reader binds all eight Linux files. The complete
runtime source inventory will still need to be measured by a future graph
build; the source-control inventory here is not that qualification.

## Honest control ancestry

The original 56 control methods remain present. Fifty-five are byte-identical.
The original Make/workflow method is explicitly extended: it first validates
and reverses only this revision's exact Make/workflow delta, retains every
prior assertion, then checks the actual five new targets, current matrix and
complete trigger dependencies. Its one-method inverse is explicit when older
control classes compare historical method text. No ROOT is redirected, and
no old Makefile is substituted for the current file.

The historical classes receive the exact byte-inverted native parent so
their original registry assumptions remain meaningful. Ten new controls
directly inspect the actual clocksource native candidate, its source/ABI/data
readers and unchanged prior three-leaf components. They also check complete
raw-word observations, all 19,900 independent model rows, and the fixed-input
source launcher's data/filesystem interface. Existing source-control process
barriers remain active. Ancestor fixture files are parsed as data, never
imported or executed.

The complete native module and complete source launcher module are not
imported by these controls. Only eleven named complete pure scalar/data
functions and eight named complete filesystem helpers are selected through
AST. The latter verify private staging, canonical output paths, exact bytes
and modes, test-method names and rejected mutations. They do not execute the
five original source suites.

## Five source targets

The separate frozen entry is tools/run_linux_ktime_leaf_checks.py,
Git baf569e575161952e38e735730232a0d6ce7fa91. Its exact CLI is:

    python3 -I -S -B tools/run_linux_ktime_leaf_checks.py \
      --component COMPONENT --output ABSOLUTE_FRESH_OUTPUT

It also accepts an optional --root. Make uses the entry's canonical checkout
default and supplies distinct output directories.

The five components are ktime_order, ktime_set, ktime_add_safe, ktime_delta,
and clocksource_delta. Their fixed staging sets contain 17, 25, 24, 28, and
21 files respectively, with 80 unique files across all branches. Their
original suite sizes are 19, 14, 14, 26, and 9; the source corpus sizes are
8,475, 9,498, 12,033, 3,314, and 19,900. These are the entry's fixed contract,
not a claim that this shared-integration control run executed those suites.

Each new Make target uses the existing logging macro, preserving exact argv,
cwd, complete stdout/stderr and exit status. Source entry outputs include
the original staged suites' reports and traces. No unsupported author
--check, --emit, --write, or unittest --output flag is invented.

Every pre-existing Make recipe remains byte-identical, including generic
qualified-tool restore/build/run/replay and alias/protected checks. The
workflow changes only its component matrix and both path-filter lists.
Existing jobs, pinned actions, readonly permission, credential setting,
non-cancelling concurrency, failure policy and always-upload behavior are
preserved. The five new matrix members use the same existing ordinary jobs.

Nested author fixtures and locked Linux source paths are listed explicitly
with **. Filter checks treat a single * as one path segment; they do not use
Python fnmatch's cross-slash behavior to claim GitHub coverage. Both push and
PR filters preserve all old entries in order and add the same new paths.

Some older source targets separately invoke C reference compilers. The
limited integration source controls and proposed fragment-only make -n
previews do not execute any Make recipe, C compiler, HIA compiler, decoder,
gate, native library, guest, or privileged operation. No workflow is
manually dispatched, retried, or cancelled by this preparation.

## Status

This document accompanies source preparation and the exact source-control
request. Actual results must come from the separately retained authorized
job reports; absence of a report never implies success. The earlier
three-leaf R1 failure and R2 56-control PASS remain frozen and separate.
