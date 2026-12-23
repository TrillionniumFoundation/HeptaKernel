# Arithmetic CI dependency review

Reviewed checkpoint: 113f31a2a9c55f1f733cabf2f95d4deb532332ef.

The sole production candidate adds validation/linux-time64-native-20261223/manifest.json to both existing push and pull_request path filters. It has exactly two additions and no deletions. Removing those additions restores the whole baseline workflow byte for byte. All jobs, commands, matrix entries, pinned actions, checkout settings, Make recipes, values staging and native/replay-control stages remain unchanged.

The arithmetic source test uses an explicit fourteen-file set and imports the existing HiaText class and argument helpers without invoking values main() or its recursive snapshot. All fourteen arithmetic source inputs were already covered by both original trigger sets. No whole-checkout snapshot regression was found. This does not prove coverage of the separate full native source-discovery closure, which was not dynamically imported or qualified in this review.

The replay-control suite reads the retained manifest before its named raw-evidence.tar.xz. Only the raw archive was covered in both baseline filter sets. The two new lines fix this concrete dependency omission.

Five static checks passed in job 1a2a1c10f78-d253-10f5a, exit 0, complete stdout 389 bytes and stderr 0. Preparation 1a2a1c0ca7e-d253-10f4f also exited 0. These were static Python and file-I/O operations. No repository module was imported or executed, and no source/model suite, Make recipe, compiler, decoder, gate, library load, native subject, guest or workflow operation ran. Thirteen reviewed input files and the candidate retained complete bytes and modes.

A local JavaScript material-collection failure occurred before any remote request because fetch_blob omitted a sha field that had been supplied separately. Its failure record is retained. It caused no remote process or filesystem mutation.

Arithmetic model/source outer stdout and stderr are currently retained in Actions console logs only; the source test report and observations are under the uploaded output directory. This is a recorded logging-scope limitation, not a claimed snapshot regression. No hosted result changes: the earlier cancelled run remains cancelled.

The raw capsule contains all reviewed source bytes, exact candidate/diff, static driver/report, input inventories, actual Git-create responses, both original durable process records and complete streams. Every member was read back in full and compared by bytes, hash, Git identity and mode. Archive PASS denotes integrity and the five static checks only.
