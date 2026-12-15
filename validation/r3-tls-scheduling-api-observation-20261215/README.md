# R3 and TLS CI scheduling: original read-only observation

This checkpoint preserves the original API bodies and source records from the observation sequence containing the UTC sample **2026-12-15 10:32:18**. No new polling, dispatch, rerun, ref change, runner allocation, compiler, native or guest execution was performed to make this archive. Raw API text is saved without reformatting; connector error envelopes are separately identified.

## R3: push accepted, queued job unassigned

The R3 compile ref points to `fd33d31e6142c6984cd6453ffd46d246c44e92d9`. Run **49515567291**, job **152441206450** and check suite **133848113769** exist for a **push** event. All are queued; workflow **454768476** is active. Job steps are empty, runner_id is zero and no runner name is assigned. There are no pending deployments or check annotations. Creation timestamps do not establish execution, even though the API also fills started_at with the same value.

The evidence proves acceptance into the queue, not why it remains there. It does not establish runner exhaustion, concurrency saturation, billing trouble, permission failure or an environment approval block.

## TLS: ref present, run registration unobserved

The dedicated ref points exactly to `1abe7d6c0d5b6e573f9e306b1cb7bdcb53271a24`. Head-based all-event runs, branch runs, check runs and check suites are all empty. Fetching the workflow by filename returns 404. The committed workflow source exists, and its branch/job guards and actual changed source paths match. No skip marker is present.

This is an unobserved registration state, not queued or failed execution. Root subsequently clarified the new ref had been created without a run and planned a later substantive fast-forward; this reviewer made no push. The repository-events endpoint is unavailable through the connector's URL allowlist, so no event-delivery cause is invented.

## Capacity and catalogue limits

The queued listing advertises four results but returns one; the in-progress listing advertises 25 but returns none. These mismatched totals do not support an account or repository concurrency diagnosis. The unfiltered recent listing does show old request run **49490518384** at source `657106a82d37434c7bb0911e9c0cfb55979138ac` completed successfully; this is only retained list metadata for that old identity, not a new full proof or R3 credit.

The original root workflow-selection JSON is included in full. It contains two 295-row path/blob/decision lists and selects only the new continuation workflow for its dedicated branch. It does not include original branch/path patterns and cannot replace a complete catalogue for selecting arbitrary future branches.

See [report.json](report.json) for exact attribution, [manifest.json](manifest.json) for every retained byte count/SHA256/Git blob, and the `api/` directory for the untouched responses. No current mutable status is inferred beyond this recorded observation.
