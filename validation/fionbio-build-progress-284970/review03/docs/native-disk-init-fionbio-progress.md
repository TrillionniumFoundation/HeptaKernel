# FIONBIO build phase observations

The ensure wrapper records optional phase timings while the existing builder
and independent verifier run. These observations help locate a long build in
native compilation, original-provider verification, linking, a binding, a stack
proof, or artifact readback. They are diagnostic records, not qualification
receipts. The existing build, cache, runtime, and test reports remain authoritative.

## Files and command protocol

`tools/ensure_disk_init_fionbio_runtime.py` keeps its existing command line.
For an existing `run_logged(command, directory, stem)` invocation, it attempts to
create `directory / (stem + ".progress.jsonl")` exclusively, with mode `0600`.
The build attempt uses its existing revision's outer directory; cache verification
uses its new verification-attempt directory. Both are outside the immutable
runtime `build/` directory. An existing progress file is never overwritten.

The original `.command.json`, `.stdout`, `.stderr`, and `.status.json` files retain
their meanings. The command argv, 7200-second timeout, return-code mappings,
compiler invocations, assertions, independent verification process, and artifact
manifest algorithm are unchanged. No progress text is sent to either standard
stream. Logging appends cannot change an already measured image, report, or
artifact manifest.

The wrapper passes one append-only file descriptor through the reserved
`HEPTA_FIONBIO_PROGRESS` environment entry. The builder admits that channel only
when its canonical path and opened regular-file identity match, it is outside
the immutable output, and it does not alias a standard stream or a multiply
linked file. The builder duplicates it to a descriptor of at least 3 and marks
both descriptors close-on-exec. Ordinary compiler and verifier subprocesses do
not inherit the channel. No logging destination is inferred from command output
or from an arbitrary filename supplied to a builder.

Direct library calls without `observe(...)`, or direct CLI execution without an
explicit inherited channel, keep logging disabled. The direct closure CLI still
initializes its original import paths before importing the optional helper.

## Reading an observation

Each complete line is JSON with schema
`heptakernel.fionbio-build-progress.v1`. A phase emits a `start` with
`state: "incomplete"`. Its matching `end` has the same `id`, elapsed monotonic
time, and either `state: "returned"` or `state: "failed"`. The end includes an
exception type or subprocess exit code when applicable. `returned` describes a
Python return; it grants no kernel or test qualification.

`id`, `parent`, and `pid` relate nested operations and the ensure subprocess.
`monotonic_ns` measures duration, while `time_ns` provides a wall-clock reference.
An unmatched start is incomplete, even if another phase later returned. A killed
process, interrupted context entry, full disk, short write, or damaged final line
can leave such an observation. A reader must not manufacture completion from
elapsed time or from the presence of another report.

The builder wraps each existing major build/readback call, its source/tool and
assembly blocks, and its two internal whole-runtime readbacks. In particular,
every actual original105 and component verifier subprocess invoked by the
FIONBIO usercopy closure gets its own `closure.worker.*` phase. Each invocation
still runs with its original argv and 600-second timeout. Timings are inclusive:
parent durations overlap child durations and must not be added as independent
work.

## Failure handling and source identity

Open, validation, encoding, append, and close failures disable observations
without printing a new diagnostic or replacing a build exception. A short append
leaves its partial final line in place; subsequent writers stop rather than
append a misleading end record. Interrupted context entry restores its parent
context and closes the ensure-owned descriptor before rethrowing the original
interruption. Normal interrupt and exit semantics are retained.

The new helper is explicitly included in runtime source inputs and in the
closure's existing static import dependency traversal. This is a new source
revision. Older frozen runtime reports are not relabeled as having been built
with instrumentation. The progress files themselves stay outside the measured
build artifacts and are never a substitute for any source or tool identity.

## Focused validation

Run `python3 -B tests/test_disk_init_fionbio_progress.py` for the isolated stdlib
regressions. They exercise short Python subprocesses, original protocol files,
incomplete/failed phases, descriptor lifetime and inheritance, closed standard
input, entry interruption, malformed channels, append failures, and the original
artifact manifest function on fixture bytes. They also normalize only the
declared observational syntax and compare all original production operations and
752 assertions with the fixed pre-change source identities.

These tests do not invoke a native compiler, a full runtime verifier, or a guest.
A complete fresh runtime build and matrix remain separate qualifications.
