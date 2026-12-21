# Fresh exact compact-release reproduction

This is a new operator-host execution on 2026-12-21 of the updated workflow's
compact release build step. It uses qualified cached Core, kernel and disjoint
producer artifacts, without rerunning those earlier bootstrap stages.

The run fetched fixed release commit 58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07,
materialized its exact 53 qualification sources plus its separate frozen lock,
and invoked the original bootstrap from that isolated source root. It freshly
rebuilt four primary compact generations, executed 204 native subjects and
24 compiler-entry calls, required exact released-lock equality, passed the
unchanged strict validator, and independently reverified the source materialization.
The historical release counts are not added to these new calls.

All four 867375-byte executable generations have SHA256
cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f.
The exact source-map, qualification and lock digests remain the original release
identities. The current shared runtime checker stayed at SHA256 5a91d2da...;
only the isolated release root contains its original bdd029a8... bytes.
No existing lock, frozen bootstrap or consumer validator was changed.

Files:

- identity.json records the successful durable process, complete artifact
  identities, scope, generations and unchanged current/frozen checker identities.
- bootstrap-report.json.gz is the exact full new bootstrap report, compressed at
  level 9 with mtime zero; it includes the complete new qualification report.
- materialization-report.json is the full Git blob/mode/source/lock receipt.
- workflow-step.py is the exact Python body extracted from the updated workflow
  and executed with its working directory at the private project root.
- run.stdout.log is the complete successful process stdout. Stderr was empty.

To reproduce, run the native-hia-compact workflow or its released-source
materialization and build step with the exact pinned checkout/map/lock and
qualified producer paths. Use new output directories. The workflow retains
the complete materialized source and compiler build artifacts, then runs the
materializer's strict --verify-report action after native qualification.

This operator-host receipt covers the release build step; GitHub CI has its
own execution record. Guest and privileged execution counts here are zero,
and full Linux acceptance remains HOLD.
