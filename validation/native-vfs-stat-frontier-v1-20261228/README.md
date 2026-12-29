# Three ordinary VFS stat targets: retained native evidence

This delivery reruns the unchanged ordinary native CLIs for
test-native-vfs-fstat, test-native-vfs-path-stat and
test-native-vfs-newfstatat. All three original runs and the archive-only
saved replay pass. It changes no kernel source, old gate, Makefile or coverage
entry.

The earlier pathname-stat and newfstatat capsules are retained under
../stat-native-rog-20261221/. Those are historical source/build domains.
This delivery records fresh executions on ai395, preserving the current
ordinary component sources and the complete original output directories.

## Actual executions

| Campaign | Main traced native calls | Publications | Refusals |
| --- | ---: | ---: | ---: |
| fstat | 5,920 | 4,991 | 929 |
| pathname stat/lstat | 18,671 | 18,525 | 146 |
| newfstatat | 14,715 | 9,353 | 5,362 |
| Total | 39,306 | 32,869 | 6,437 |

The original fstat CLI also performs 130 native comparisons alongside 130
raw host-Linux fstat calls, and 39 native calls with ordinary process guard
pages/read-only inputs. Thus the actual native total is 39,475, with the 130
Linux reference calls counted separately. The report records the actual host
release; this is not execution of the pinned Linux baseline.

The pathname-stat and newfstatat campaigns compare 445,448,964 complete root
bytes and 6,410,112 canary bytes. Their native expectations are computed before
the component call. They use ordinary caller-owned buffers; there are no guest
boots, guest syscall entries, privileged terminals or physical-memory accesses.

All three components were compiled twice using the existing qualified views
compiler. Pathname-stat and newfstatat additionally retain their unchanged
ordinary one-object admission gate: one ABI record, zero relocations, code 0,
capacity 24. Object, linked and loaded text equality was checked by the original
CLIs. The five external tool identities, their original qualification receipts
and source locks are retained; compiler payload is not duplicated in this
archive.

## Complete raw material and saved replay

raw-evidence.tar.xz contains 375 regular files, 20,552,077 uncompressed file
bytes, all three complete original output directories, authoritative process
launch/terminal/log receipts, 91 bound source files, and the exact packaging and
reader scripts. MANIFEST.json checks every other member. PACKAGE.json binds
original reports and separates main traced calls, supplemental fstat calls and
Linux reference calls. SOURCE_BINDINGS.json maps each original source to every
retained copy.

Archive SHA256:

    fb15cec1a409e6238ef0555393f4a608648641f06a9dcc509da35cde58d05a29

Compressed bytes: 2,496,140.

Run the saved verifier from any checkout with a fresh output path:

    python3 -I -S -B verify_saved.py \
      --archive raw-evidence.tar.xz \
      --sha256 fb15cec1a409e6238ef0555393f4a608648641f06a9dcc509da35cde58d05a29 \
      --output /absolute/fresh-replay.json \
      --controls

It checks the external archive pin, exact membership, hashes, modes, report and
process identities, both compile-output copies, object/linked text, then
restores only verified frozen Python inputs. Named native-library loading and
child process execution are rejected during replay. It never loads the saved
component libraries.

All 39,306 trace rows are checked against the original oracle and the authored
fixture order. The wrapper adds an exact fixture-order check to the historical
pathname-stat replay. For fstat, it regenerates the original campaign and
supplies the recorded result/user/state through a saved-data adapter, without
calling native code. Nine changed-index/label/result/root/output/canary/count/
guest/adoption controls are rejected.

The original fstat trace stores pre-call request/user/state and post-call
user/state only. Request and canary preservation was checked during the
original native execution, but those post-call bytes are not present in the
trace. The saved verifier states this limit and does not manufacture them.
The supplemental 130 comparisons and 39 protected calls are retained in their
original reports and stdout, not added to the 39,306 trace-replay count.

This is replay with the same original semantic oracles. It is not another
independent semantic audit, a new compiler qualification or a rerun of the full
producer verifier in a rewritten path domain. Replay adds zero native calls.

## Candidate and acceptance boundary

The execution checkout's Git HEAD was
88be39fad9d1e21a37185c480d8f904d6545804e; its exact original native source and
tool inputs are preserved by identity. Other untracked work in that shared
checkout does not supply evidence for these components.

The batch reports default_runtime_adopted=false, runtime_qualified=false and
full_linux_acceptance=HOLD. It does not alter the retained 68-of-83 runtime102
snapshot or transfer an opt-in guest result to the default image. The separate comparison
with the completed fresh runtime102 report is described below. A matching
source alone is not execution of the candidate's complete object or image.

The bounded contracts remain the resident namespace, stable exclusive buffers
and fixed represented user window. General filesystem semantics, process-owned
user transport, concurrency and whole-Linux acceptance remain outside this
batch.

## Fresh runtime102 identity comparison

The completed fresh runtime102 composition report is bound in
candidate-binding.json. All 102 original inventory objects and both final
images were reread by identity. The complete freshly tested fstat and
newfstatat objects are exact members of that inventory. The standalone
pathname-stat object is not a separate member: only its source identity is
bound here. This source match does not transfer standalone-object execution
credit to the image's embedded frame implementation.

The report records no new candidate execution or default-adoption change.
The root reviewer independently reran the saved archive reader, again checking
39,306 trace rows with zero additional native calls; its report identity is
retained in summary.json. These are separate readback executions with the
same original semantic oracles.

To repeat the identity comparison after the completed report is available:

    python3 -I -S -B bind_candidate.py \
      --runtime-report /absolute/runtime102/report.json \
      --runs /absolute/vfs-stat-native-r1 \
      --output /absolute/fresh-candidate-binding.json
