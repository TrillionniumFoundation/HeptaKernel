# Continuous native qualification of paired-image application

The `native-task-pair-image-apply-v1.yml` workflow compiles the checked-out HIA
image executor and runs its complete ordinary-host campaign. It restores only
the two qualified compiler executables from the preserved original capsule;
the historical subject objects are not used as the new build. The compiler
bytes have the identities already required by the native runner.

Before executing either compiler, the preparation step verifies all 3,532
capsule members and their complete 19,776,145 bytes, including POSIX modes.
It checks the exact capsule and manifest digests, selects each compiler by its
full digest and length, and writes it to a fresh private evidence directory.
No archive member is extracted to its historical absolute path. The current
source, helper, ABI, policy, workflow and evidence dependencies are copied and
hashed before the native campaign.

The native runner compiles production source twice and each of two faulty
variants twice. Every linked object passes the original HIA admission gate,
whole-text and ABI comparisons, loaded-text checks, and the unchanged
65,536-byte ordinary-host stack policy. Expected results come from the
independent role-based byte model. The campaign requires 1,795 production
calls, including retained-buffer reuse, plus the two separately identified
negative-control calls. It checks every guarded input and output byte.

A separate saved replay rereads the observations without new subject or
compiler calls. Finalization binds the native report's source list to the
pre-execution snapshots, checks the restored compilers again, and verifies the
exact production/control counts. A successful archive step means that the
available files were preserved and read back; qualification requires the
separate finalization step to succeed. Both successful and partial campaigns
retain their raw inputs, outputs, guards, transcripts, objects and logs.

The workflow runs on relevant pushes, pull requests, or explicit manual
dispatch. It contains no recurring schedule. Its evidence is an ordinary
host execution: physical aliases, page-ownership transfer, user-task
activation, and default runtime adoption require their own integration.
Full Linux acceptance remains `HOLD`.

## Local execution

Use a fresh absolute evidence path outside the checkout:

```sh
python3 -I -S -B tools/task_pair_image_apply_v1_ci.py prepare --output /fresh/evidence
TMPDIR=/fresh/evidence/tmp python3 -I -S -B tests/test_task_pair_image_apply_v1_native.py \
  --compiler /fresh/evidence/tools/disjoint --core-compiler /fresh/evidence/tools/core \
  --support-root "$PWD" --output /fresh/evidence/native \
  > /fresh/evidence/native.stdout 2> /fresh/evidence/native.stderr
TMPDIR=/fresh/evidence/tmp python3 -I -S -B tests/test_task_pair_image_apply_v1_native.py \
  --verify-report /fresh/evidence/native/report.json > /fresh/evidence/saved.stdout
python3 -I -S -B tools/task_pair_image_apply_v1_ci.py finalize --output /fresh/evidence
python3 -I -S -B tools/task_pair_image_apply_v1_ci.py retain --output /fresh/evidence
```

The last command is also useful after an earlier command fails. It writes
the archive and its complete inventory next to the evidence directory and
does not change the native qualification outcome.
