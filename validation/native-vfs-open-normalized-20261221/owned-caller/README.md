# Independent normalized owned-open caller review

This capsule retains 298 actual host-native calls against the explicit normalized-open
runtime candidate. The unchanged HIA caller, original legacy-open adapter and selected
normalized-open owner are real compiled objects. Packet, physical-copy planner and
transfer imports use the existing bounded C doubles. Guest, privileged and pinned-Linux
execution counts are zero; default runtime selection is unchanged.

There are 288 EINVAL checks, 8 capture-integrity EIO checks and 2 retained ordinary
successes. The real owner is entered 290 times. Every call compares the complete
160-byte register root, 4096-byte user root and 122880-byte context root, plus exterior
guards: 37,886,528 root bytes in total. Canonical state stays unchanged on refusal;
private capture scratch and result fields follow the existing caller contract. Cases
cover open/openat, two addresses, empty/short/full capture, planner EFAULT, three
descriptor masks, high flag bits and declared-profile O_CREAT|O_DIRECTORY combinations.
Unsupported O_PATH/tmpfile flags are excluded.

The driver changes only test fixtures and the expected-result function in its process.
Original frame/provider verifiers run before and after calls under explicit candidate
selection. Sources, reports, actual objects and loaded text are checked again. New errno
cases use a constant errno and complete-root model; two ordinary successes use the
existing model. No source or verifier is modified.

independent-report.json identifies selected inputs, the original harness report and
complete compressed trace, with actual argv. report.json.gz is the exact full original
harness report compressed with gzip level 9 and mtime 0. calls.jsonl.gz is the original
compressed trace copied byte for byte.

Reproduce with the exact pinned candidate source and completed native artifacts:

    TMPDIR=/private/writable/tmp python3 -I -S -B independent_owned_caller_v3.py \
      --source /candidate/source \
      --native-report /candidate/runtime/native/report.json \
      --output /new/owned-caller-review

The output directory must not exist. Assertions and working cc/ld are required. The
driver neither compiles HIA nor boots a kernel. Two earlier private driver attempts
exited during receipt-shape preflight before any native call, so their counts are zero.
The retained successful run is job 1a2992ee449-d253-4289 (exit 0).

The namespace and flag profile remain bounded. Full Linux acceptance is HOLD; this
review does not substitute for guest qualification.
