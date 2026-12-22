# Cancelled R6: recorded child reports

This is a read-only observation of the cancelled 6ffd63cc campaign, not a new qualification run. The original campaign remains FAIL, cancelled, and has zero guest executions. The inspector imported no project module and ran no build, verifier, saved replay, extraction, or restart.

Five exact report paths were read once. Each complete file's byte count, SHA-256, and mode matches the original retained full archive manifest (SHA-256 488fd7f36424cc9deac3eeb36533b73644652a4afa719bb269c7f685dad3e1ba). Only the first archive manifest was read; the complete existing archive was not rescanned.

The original native101 report records COMPILED with 101 object paths and 101 object hashes; the candidate records COMPILED and two identical native compiles; selection records STRUCTURALLY_SELECTED; the current102 image report records LINKED with 102 objects. These are original reports' recorded statuses, not newly executed validation claims.

The original parent source-build report is still BUILDING at stage image. Its journal records native101, candidate, selection and image PASS, but children contains only native, candidate and selection; no completed BUILT parent was published. The source builder writes this journal before adding the image child and completing its final full verification. The original CLI stage then failed on cancellation; independent source verification, transport, transport replay and guests were not completed by this campaign. A LINKED child does not make the cancelled cache or the whole kernel qualified.

raw-stdout.json is the exact complete 53,895-byte durable stdout from read-only job 1a29d653462-d253-9a73 (exit 0, stderr empty). summary.json is a projection of that output. inspect.py is the exact executed stdin. status-result.json and launch-result.json retain the actual connector responses.
