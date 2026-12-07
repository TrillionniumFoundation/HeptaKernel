# Pinned Linux source inventory: qualified tree, bounded candidates

The host-only campaign reconstructs the **complete tracked Git tree** at the
fixed Linux commit. It also records a deliberately bounded inventory of
physical Kconfig definition candidates, architecture syscall-table paths,
and candidate UAPI header paths. The complete tree result does not establish
complete configuration, ABI, UAPI, driver-ID or kernel behavior coverage.

`inventory_complete=false` and `full_rewrite_complete=false` remain unchanged.
No full-acceptance gate is promoted, and `compatibility/coverage.json`, all
source-family identities and all 422 x86-64 syscall-table obligations are
unchanged by this checkpoint.

## Exact identities

| Item | Identity |
| --- | --- |
| Linux commit | `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` |
| Linux root tree | `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77` |
| Qualified tool/test commit | `aa7752debea34c0c880f53631cd2af8081d27113` |
| Original qualification evidence commit | `077f7d286e677e32081df1a620b82a8e065add73` |
| Original evidence archive SHA-256 | `bfb45f14297a9a383e707d5638a5d2ed4627b539d5748411693c9a24296b0d81` |

The raw pinned commit is retained and independently rehashed using Git's
object header. The root tree in that commit is the completeness anchor.
Local replacement objects are disabled. The declared Linux version and
release metadata remain those of the existing source lock; this campaign
does not requalify upstream release signatures.

## Results and what they mean

| Inventory | Result | Qualified interpretation |
| --- | ---: | --- |
| Tracked leaf paths | 96,081 | Every recursive tracked leaf with exact mode, type, raw path bytes and object ID |
| Regular non-executable blobs | 94,636 | Mode `100644`; contents were not all fetched or inspected |
| Executable blobs | 1,343 | Mode `100755`; no code was executed |
| Symlinks | 102 | Mode `120000`; opaque tracked leaves, never followed |
| Directory positions | 6,284 | Every recursive directory object ID |
| Reconstructed tree positions, including root | 6,285 | Every reconstructed Git tree hash equals its pinned object ID |
| Kconfig candidate paths | 1,942 | Basename exactly `Kconfig` or beginning `Kconfig.` |
| Distinct Kconfig blobs read and rehashed | 1,938 | All 1,942 selected paths are regular files in this source tree |
| Physical declaration candidates | 22,673 | Source locations beginning with `config` or `menuconfig`, including lexical false positives |
| Candidates with a literal symbol token | 22,667 | 21,895 distinct token spellings; repeated definitions remain separate |
| Explicitly unparsed candidates | 6 | Four help-like prose lines and two template operands, all retained |
| Numeric-leading literal candidates | 85 | Includes names such as `64BIT`, `9P_FS` and `6LOWPAN` |
| Architecture syscall-table path candidates | 14 | Paths below `arch/` containing `/syscalls/` and ending `.tbl` |
| Generic syscall-table path candidates | 1 | Exact tracked path `scripts/syscall.tbl` |
| UAPI header path candidates | 1,415 | Tracked `.h` paths in the two explicitly selected UAPI path families |

Kconfig counts are **not counts of active or semantically resolved Linux
options**. Help text, conditional branches, examples and templates remain
visible. The scanner accepts numeric-leading literal tokens, preserves
unsupported operands as explicit candidates, and does not infer a shorter
valid name from an invalid or templated operand. Only LF separates physical
source lines; CRLF is retained and formfeed/embedded CR do not invent extra
line numbers. Every location carries an immutable blob ID, physical line,
byte interval and exact original line bytes.

The UAPI selector is limited to `include/uapi/**/*.h` and
`arch/<name>/include/uapi/**/*.h`, including direct children of each UAPI
directory. Other header locations, tools mirrors, generated headers,
preprocessing, export rules and type/layout semantics are not resolved.
The syscall path selector is similarly explicit: architectures without a
matching tracked table are not thereby declared to lack syscall ABIs.
No syscall-table or UAPI-header contents are read by this command.

## Artifacts

| File | Contents |
| --- | --- |
| `tracked-tree.ls-tree.z.xz` | One compressed, lossless recursive Git tree listing; leaves and directory identities |
| `pinned-commit.raw` | Exact immutable commit bytes binding the root tree |
| `kconfig-files.jsonl.xz` | Every selected Kconfig path, blob identity, verified content size/SHA-256 and candidate count |
| `kconfig-declarations.jsonl.xz` | All physical definition candidates, including repeated symbols and unparsed operands |
| `arch-syscall-table-paths.jsonl.xz` | Architecture table path candidates with exact modes and blob IDs |
| `generic-syscall-table-paths.jsonl.xz` | Generic table path candidate with exact mode and blob ID |
| `uapi-header-paths.jsonl.xz` | Candidate UAPI header paths with exact modes and blob IDs |
| `inventory-report.json` | Counts, selectors, boundaries, producer hashes and compressed/uncompressed artifact digests |
| `verification.json` | Original independent readback, tree reconstruction, leaf re-enumeration and source replay result |
| `host-tests.log` | Original output of all 14 adversarial host tests |
| `reproduction.json` | Byte-for-byte identity of all eight reproduced artifact/report files |
| `build.log`, `reproduction-build.log` | Complete original exporter outputs from both executions |
| `qualification.json` | Original commands, exit status, timing and host tool versions |
| `scope-guard.json` | Original scope, completion flags, gate statuses and family/syscall identity digests |
| `original-evidence.tar.xz` | Frozen original campaign evidence and exact tool/test/lock/coverage sources, 3,558,192 bytes |
| `summary.json` | Review summary, original evidence hashes and unresolved full-inventory obligations |

After decompression, each tree record has the exact size-free Git form
`MODE TYPE OID<TAB>RAW_PATH<NUL>`. Filenames can contain whitespace, tabs,
newlines or invalid UTF-8; the NUL terminator and first tab are authoritative.
The JSONL ledgers retain `path_b64` for raw path bytes, and a readable `path`
only when UTF-8 decoding succeeds. The root itself is carried in the pinned
commit and report rather than represented as a fake path row. Full-tree blob
sizes are intentionally absent: asking for them would hydrate unrelated
objects in a filtered clone.

The evidence archive was created in the same shell process immediately after
qualification, then uploaded and its remote object identity confirmed. It is
an immutable original campaign snapshot. Later README/summary packaging does
not replace the original logs or artifacts.

## Reproduce and verify

Use the existing shallow, filtered, sparse Linux checkout at the exact pinned
HEAD. The command requires commit/tree objects and the selected Kconfig blobs;
it does not require every Linux blob or a full checkout. It explicitly sets
`GIT_NO_LAZY_FETCH=1`, and a missing selected Kconfig blob is a hard error. All
selected blobs were already available for this campaign; no extra source
download or sparse-checkout expansion was required.

Run from the HeptaKernel repository root:

```sh
python3 -I -B tests/test_linux_sparse_inventory.py
python3 -I -B tools/linux_sparse_inventory.py \
  --repo /path/to/exact-pinned-linux-checkout \
  --lock compatibility/linux-source-lock.json \
  --out /tmp/linux-sparse-inventory
python3 -I -B tools/linux_sparse_inventory.py --verify \
  --repo /path/to/exact-pinned-linux-checkout \
  --lock compatibility/linux-source-lock.json \
  --out /tmp/linux-sparse-inventory
```

To read back this stored checkpoint instead of generating new output, pass
`--out validation/linux-source-inventory-20261207` to `--verify`. Python's
standard library and a Git version supporting `GIT_NO_LAZY_FETCH` suffice.
The exact original host versions are recorded in `qualification.json`.

The verifier consumes the written compressed artifacts, checks both compressed
and uncompressed hashes and sizes, reconstructs all trees with the existing
independent Git tree verifier, and compares a separate `git ls-tree -r -z`
leaf enumeration to the complete written ledger. Duplicate raw paths and
duplicate source positions are rejected. It rereads and rehashes the selected
Kconfig blobs and replays the bounded candidate ledgers. All counts are
recomputed. A second complete export produced byte-identical compressed
manifests and report.

The 14 host tests include deliberately missing unrelated blobs, a missing
selected Kconfig blob, wrong pinned HEAD, worktree poisoning, unusual raw
filenames, executable/symlink/Gitlink modes, numeric-leading names,
CRLF/physical-line offsets, unsupported operands, duplicate paths, truncated
records, forged counts, forged source locations and a missing entire subtree
whose artifact hash was maliciously recomputed. The last case still fails
against the root tree in the original pinned commit.

## Work remaining before the source-inventory gate can close

1. Evaluate real Kconfig grammar and source inclusion, variables, conditions,
   help context, continuation semantics and architecture/build configurations.
   Lexical candidates cannot establish complete active symbol sets or
   configuration satisfiability.
2. Resolve all architecture ABIs, native and compat syscall dispatch and
   generated tables, calling conventions, argument and structure layouts,
   and observable error semantics.
3. Resolve exported and generated UAPI, preprocessing and layout, and the
   ioctl, netlink, procfs/sysfs and vDSO obligations beyond path discovery.
4. Extract concrete driver IDs, match-table contents, driver activation
   dependencies, firmware/external obligations and their mappings.
5. Map the resulting source obligations to HIA implementations and independent
   behavior evidence without narrowing the pinned whole-Linux scope.

The completed tree identity component is a foundation for those tasks. It
does not close the broader `scope-source-inventory` acceptance gate or any
other Linux acceptance gate.

## Fresh main integration review

`main-integration.json` and `main-repeat.json` retain the independent root review
and a fresh execution of all 14 adversarial tests, producer and readback. The
seven generated artifacts and producer report match their committed originals
byte for byte. Each explicit original path, SHA-256 and Git blob ID is recorded;
`main-repeat-receipt.tar.xz` stores all fresh command stdout/stderr and the full
comparison map without duplicating unchanged 3.5 MB payloads. The scope gate
moves only to IN_PROGRESS. This adds no target behavior or full closure credit.
