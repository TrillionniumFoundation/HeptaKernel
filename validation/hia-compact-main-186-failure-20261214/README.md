# Main 186 compact released-profile failure

Exact main source `186f95939a37f129497d0369aee9e545f5a87870` failed the dedicated compact compiler workflow. The complete original job log and Actions metadata are retained here.

- [Run 49350309245](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309245)
- [Job 151869477538](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309245/job/151869477538)
- Actual job execution: **2026-12-14T18:01:23Z to 2026-12-14T18:03:30Z**, conclusion **failure**.

## Observed first failure

Step 11, `Build and qualify the isolated native compact compiler`, reached `tools/bootstrap_hia_compact.py:279` and raised:

> AssertionError: compact profile does not reproduce its exact released lock

The exact failed expression is `json.loads(LOCK.read_bytes()) == candidate`. The command was in released mode, with no `--candidate` argument. The main-only check requiring the release lock was satisfied. Removing that guard or allowing candidate mode would change the qualification requirement and is not a fix for this observation.

Four compiler stages did complete. All four printed **867375-byte** outputs with SHA-256 `cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`, matching the frozen compiler identity. Their exact observations are retained separately. Successful compiler reproduction does not make the released qualification pass.

The source control flow reaches the strict comparison only after the ordinary qualifier returned status PASS and the candidate JSON was written. This is an explicitly labeled inference from the exact code and traceback. The final source/tool/artifact readback and released validation after that comparison did not complete. No complete released PASS receipt was emitted.

## Exact source dependency change

`tools/compact_frames.py:22` imports `decode` and `direct_target` from `check_disk_init_boot_stack`. The compact bootstrap's `input_paths()` recursively collects local Python imports, and `identities()` hashes each complete source file. The whole stack-checker file therefore belongs to the frozen compact compiler source closure even though compact frames use only its decoding helpers.

The retained successful source is `58a796fcc9a5b62eabc6abe0ed2f32f5c135ca07`. Its 53-entry source map was independently read from the existing evidence directory and compared with the retained original artifact report. Both maps match the frozen release digest. All 53 paths were compared against the exact nontruncated main186 Git tree:

- **52 input Git blobs are identical.**
- The only changed input is `tools/check_disk_init_boot_stack.py`.
- Original blob: `21dc285a6edaff200e0207a59ad6c95a097646c6`, SHA-256 `bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`.
- Main186 blob: `e1f11683ef0d0447d31929ecfcceb0a2fc426461`, SHA-256 `9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49`.

Using the bootstrap's sorted compact JSON encoding, the original map digest is `7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`. The same 53-input map with the actual main checker digest is `710ce7d31227688a85a0050e6a726d0bcd0ac70e0854d431e5de2283a24cf076`. The complete per-path comparison and recomputed map are retained in `source-input-delta.json`.

The main186 and runtime98-candidate714 compact release-lock files are byte-identical. Candidate714 retains the original checker blob. This main-source dependency change must not be attributed to the unchanged candidate714 run.

The source writes `candidate-lock.json` before the assertion, and the workflow uploads the containing compiler directory. Its expected archive member is `compact-compiler/candidate-lock.json`. This reviewer has not independently extracted that current ZIP or confirmed that member's bytes. The precise 53-input delta above is established from source identities and the historical artifact map; it does not claim that every other generated-candidate field equals the frozen lock. Those remaining candidate differences are unasserted until the original JSON is read.

## Evidence custody and limits

The raw job log is **147935 UTF-8 bytes**, SHA-256 `9d06551c98ede568cff1349cf9a2ede0ffcd04a231bc47f6f822bca27ebee7dc`. Nine JSON observations were parsed from it. The original traceback and four compact compiler outputs are retained without relabeling the failed run.

[Artifact 16791243956](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49350309245/artifacts/16791243956) is **25424695 bytes**, SHA-256 `e2641162dfb7e9f01f2a0611169a1cc14c27f84cc760eefdd84760b43d0fa102`. Its Actions API identity matches the original uploader log. ZIP download, extraction and member execution were not performed by this reviewer.

The historical source-input map, comparison, retained artifact report and run metadata were read from their exact main186 blobs and checked against their existing evidence manifest. This is a read of previously retained evidence, not a new compiler or subject execution.

This evidence commit adds only logs, JSON and Markdown. It changes no compiler, profile, release lock, test, workflow or ref. The failure remains a failure. Whole Linux acceptance remains **HOLD**.
