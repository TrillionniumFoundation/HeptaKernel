# itimerspec64_valid native source/tool preflight

This is an unexecuted preparation of a read-only preflight. The root operator owns the first execution. It does not repeat source tests, a source VM, compiler bootstrap, any native campaign, or saved replay.

## Frozen inputs

The input manifest has exactly seven keys: `schema`, `root`, `worktree`, `qualified_root`, `source_files`, `qualified_files`, and `external_tools`.

- Schema: `heptakernel.itimerspec64-valid-native-first-preflight-inputs.v1`.
- Root: `/tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2`.
- Worktree and qualified tools are direct children named `worktree` and `qualified-tools`.
- Source inventory: 182 ordinary files, 2,266,780 bytes. It retains all 157 previous files unchanged, plus 17 component files, two shared provider files, and six native files.
- Qualified inventory: the same 43 ordinary files, 10,241,934 bytes. No bootstrap or dynamic restoration is requested.
- External inventory: the same seven individually pinned actual Python, objdump, GCC, cc1, as, collect2 and ld files from the supplied baseline. The controller does not run executable-discovery probes.
- Each source/tool row has exactly `path, bytes, sha256, git_blob, mode`; an external row additionally has `role`. Source/tool paths are relative, canonical and ASCII-sorted. External paths are absolute. Counts and modes are exact integer values; duplicates, floating JSON tokens, unsafe integers, symlinks and runtime-sidecar names are refused.

Root's actual manifest is Git `b9c9731dd1e0d1fec25a27bc1b7a5b63df54cfe2`, 62844 bytes, SHA256 `b250a3729772fad09fc6247a19f4cfae21eddd6dcbb5ad2b2de7307c0807a7e5`. Its metadata rows were compared against the independently assembled frozen union using pure JavaScript. This comparison was not an observation of the host files.

The controller is Git `cbcabd1b6d050fb7c28d5d22f3b6977fd13ade58`, 39740 bytes, SHA256 `d73da95b9e0ec177c31c5ee8317ea8ef6c24f51404e9df380b89321f3dd532d8`. The complete text was read back from Git. Its 20 explicit substitutions reverse to the complete qualified provider `f4a8fa122233b29f27051daca5ec1dd03b959e64`.

## First command, owned by root

Place the immutable controller and manifest as ordinary files outside the two frozen trees. Choose a previously absent output direct child of the root. For example:

```sh
LC_ALL=C LANG=C /usr/bin/python3.13 -I -S -B \
  /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/preparation/itimerspec-native-preflight-r1.py \
  --manifest /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/input-manifest.json \
  --expected-manifest-sha256 b250a3729772fad09fc6247a19f4cfae21eddd6dcbb5ad2b2de7307c0807a7e5 \
  --expected-controller-sha256 d73da95b9e0ec177c31c5ee8317ea8ef6c24f51404e9df380b89321f3dd532d8 \
  --output /tmp/heptakernel-0095-itimerspec64-valid-v1-native-r2/source-tool-preflight-r1
```

The expected interpreter resolves to the manifest's Python identity. Use the existing actual manifest bytes; reserialization changes its command-line SHA256. No command above has been executed by the preparation author.

## Future preflight boundary

The controller reads and verifies every ordinary source/tool byte and mode before and after its checks. Only the two explicitly frozen source/tool trees are inventoried; it does not enumerate the campaign root, other jobs, transfer areas or runtime sidecars.

It parses the frozen Python sources for syntax and static local import edges, then imports the pinned driver through a verified-source loader. Local bytecode caches, unlisted local packages and imports of the new tests are refused. Catalog/model/source-VM/test functions and author generation/check functions remain denied; the author's file-list function is permitted solely for dependency closure.

The future driver calls are `inputs()`, `reference.original.verify_sources(source)`, `check_source()` and `public_abi()`. They perform dependency identity and original-C provenance/file checks. The controller never calls `planned()`, an author generation/check entrypoint, a test or a catalog evaluator.

The component check binds one export, logical parameter code 6, two physical words, effect mask 10, two source functions, 12 blocks and 51 instructions. The original C contract is a readonly 32-byte object aligned to eight bytes and a genuine C bool return. The already pinned ABI contains a signed shape errno, so this ABI object is parsed separately from the unsigned identity-manifest parser.

The report records 7,704 HIA calls, 7,566 C calls, 13 modules, 39 HIA compiler processes, 13 prelinks and 39 saved decoders only under `expected_plan_not_executed`. They are not execution observations.

The original 43-file qualified-tool validation, decoder file-identity check, actual GNU compiler path resolution, LP64/runtime API-presence checks, source/import audit, signal handling and terminal sealing are retained. Compiler/helper queries are not run. A single standard-library `ctypes.PyDLL(None)` initialization during import is explicitly accounted for as process scope; target libraries, symbol resolution and raw-memory/FFI activity are denied.

## Output and failure preservation

The output directory is newly created with mode 0700 before the audited checks. The final `report.json` uses exclusive creation and mode 0600, followed by a byte/mode readback. A successful report has status `PASS` and stage `FILE_ONLY_SOURCE_TOOL_PREFLIGHT_COMPLETE`.

Retain the exact request, process result, stdout, stderr and report if created. Early manifest/output refusal may occur before a report exists; preserve that actual state. Do not overwrite the output or silently retry an unknown effect. The root operator decides any concrete correction and a fresh attempt.

This source preparation ran no Python AST, candidate import, test, VM, compiler, decoder, target, guest, host command or Git ref operation. Full Linux acceptance remains HOLD.
