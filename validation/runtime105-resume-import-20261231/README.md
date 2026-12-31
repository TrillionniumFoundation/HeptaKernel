# Runtime105 restored consumer import failure and published repair

Run 52947351877, job 163928120699, failed at step 11 before guest execution. The original failed build from run 52919358826 had been restored and all 617 original source files admitted. Importing the restored clock regression then raised ModuleNotFoundError for restore_hia_runtime105_failed_diagnostic_v1.

The dependency chain is the complete clock test module, restored_clock, failed_guest_diagnostic, and the existing write_member helper. The workflow had already downloaded and frozen the helper, but omitted it from its explicit additions installed into the historical checkout.

## Already published repair

Concurrent commit b8dd79cc6c2f91ff1b46644b204bcc1362bc8723 adds that helper to the installation tuple. Its workflow blob is f1eb40f86d8b066a867b10375353297ec1d23ad1. This delivery preserves that repair and does not modify any workflow or trigger another CI run. The existing second resume run is 52949703838.

The standalone regression reads the actual workflow additions tuple, copies exactly those files plus the original strict reader into an isolated directory, and imports the complete existing clock test module. A child audit guard rejects subprocess/native loading, process creation and networking during import. The original provider and restored guest runner are not imported.

The historical missing-helper layout and original workflow each reproduce the actual ModuleNotFoundError and exit 1. The exact already-published workflow imports all five required local helper modules and exits 0. The module's OUTCOMES remains empty: no clock checks, namespace probe, provider admission, compiler, native subject or guest is executed. Python 3.14.4 is separately identified in the receipts; it is not represented as the original CI interpreter.

Run the preserved regression in a checkout with:

    python3 -I -S -B tests/test_hia_runtime105_restored_consumer_imports_v1.py --output /absolute/fresh/output

The earlier local candidate included test wiring and passed 13 Bash syntax checks with a complete source inverse. It was superseded when the concurrent repair was found and was never published. Its files and logs remain clearly separate from published-workflow.yml and published-execution, which bind the exact main repair.

## Original failure custody

Artifact 18323312006 was read completely. Its ZIP is 72,868,618 bytes with SHA256 69056863b7bd86c3cbacf35bf20408f12d187419c4dc7440b909d897978bed87. The original outer tar is 72,853,100 bytes with SHA256 bae56a7028dc3d235b3be8a81f768f7e65bf2548b233e88823526e9dac3ca152.

The unchanged strict reader verified all 80 outer archive members and 89,586,026 payload bytes, all modes and hashes, and the complete XZ/tar ending. The original clock-controls stderr, empty stdout and exit 1 are retained, together with the full decoded job log, API metadata, source-admission and final original-byte readback receipts. No completion.json, execution directory or aggregate directory exists in that failed archive.

The outer archive's embedded original build tar/index were fully byte-verified but are not duplicated in this small capsule. They remain available in the pinned Actions artifact. The original failed run remains failure, and no successful checkpoint is selected or fabricated.

## Recovery capsule

All 284 members, 2370971 payload bytes, sizes, modes, hashes and complete archive termination were independently reread. Capsule size: 400712 bytes. SHA256: 5ace9efc416f2c046ff9244651ed326f32cfd47a969cadeba981f9730b2f501f.

The source snapshots, standalone test, all child streams, execution driver sources, and original durable host job requests/exits are retained. The temporary artifact download access URL is excluded.

This establishes the missing import dependency and verifies the exact published source repair. The full clock checks, complete original provider/image/stack admission, 24 guests and semantic replay remain obligations of the original resume CI. The independent fresh-build run 52941398550 is unchanged. Full Linux acceptance remains HOLD.
