# Ordinary directory fstat and enumeration v1 campaign

The versioned entry points combine the directory fstat owner with the stack-bounded enumeration derivative and the original coordinator, linearizer, snapshot and dirent emitter. All execution uses ordinary host buffers. The campaign qualifies that six-object composition; default syscall adoption, actual usercopy, physical grants and guest execution remain outside its scope.

## Restored original tools

The CI uses the already published Core, Views and Disjoint qualification directories in the R3 object capsule published at commit `fc422a8e18893b08ff3708b12af487504cb3dc4f`. It restores exactly 43 tool files from:

- Capsule: `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3/raw-evidence.tar.xz`.
- Size: 1,320,364 bytes.
- SHA256: `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`.
- Git blob: `80b0ef4362e58cc75be8f16df94a1372619813a6`.
- Complete capsule inventory: 455 regular files and 21,021,422 payload bytes.

Before selecting the tool directories, the restorer reads every member and verifies its exact path, size, mode, SHA256 and Git identity. Duplicate names, traversal, aliases, links, special files, missing members and unlisted members are rejected. After restoring the three original tool directories, it calls the six-object builder's original qualification functions with process launch and native loading forbidden.

This stage preserves historical compiler receipts and checks the current original locks. It does not bootstrap a compiler or use historical subject objects as the new graph. No Kernel producer or guest command is present.

## Independent Make entry points

Use a fresh output directory outside the source tree. Defaults live in the sibling `heptakernel-dirfd-stat-enumeration-v1` directory. The runner requires an absolute, current-user-owned TMPDIR with mode 0700. The targets create the private default when absent and retain the runner's checks on an existing directory.

Run the source and CI controls, then restore qualified tools:

    make check-ext2-dir-fd-stat-enumeration-v1-source
    make restore-ext2-dir-fd-stat-enumeration-v1-tools

Build the fresh graph with explicit tool paths:

    make build-ext2-dir-fd-stat-enumeration-v1-native \
      DIRFD_STAT_ENUM_V1_CORE_COMPILER="$PWD/../heptakernel-dirfd-stat-enumeration-v1/restored-tools/qualified-tools/core/native-compiler-rebuilt-2" \
      DIRFD_STAT_ENUM_V1_VIEWS_COMPILER_DIR="$PWD/../heptakernel-dirfd-stat-enumeration-v1/restored-tools/qualified-tools/views" \
      DIRFD_STAT_ENUM_V1_DISJOINT_COMPILER_DIR="$PWD/../heptakernel-dirfd-stat-enumeration-v1/restored-tools/qualified-tools/disjoint"

Run the native host observations and their independent saved replay:

    make test-ext2-dir-fd-stat-enumeration-v1
    make verify-ext2-dir-fd-stat-enumeration-v1-saved

The saved target has no dependency on build or live execution. It accepts the original native report and a new output directory, verifies the complete graph and original observations, and performs zero subject loads and calls.

## Six-object and stack contract

The graph must have schema `heptakernel.ext2-dir-fd-stat-owner-v1-enumeration-native.v2`, six objects, 15 ABI records, six rel32 imports, nine exports and 4,992 metadata bytes. Its 12 subject compiles and one ordinary admission-gate compile are counted as 13 new HIA compiler processes. The gate must execute once successfully.

Every declared export is independently analyzed. The original 65,536-byte stack budget, factor three, 4,096-byte reserve and eight-byte external return remain mandatory. R3's source change preserves 19 complete original helpers and reconstructs both original exported bodies exactly. Its capture helpers retain the original pre-provider cursor, completed byte count and raw count. The bounded comparison equivalence is documented and checked by the author controls.

The separately recorded R3 graph measured probe at 65,248 bytes and replay at exactly 65,536. The fresh CI build must recompute the full graph itself. The replay bound has no policy headroom; these ordinary standalone measurements cannot qualify a new caller, larger integration or guest stack.

## Model, native and saved accounting

The runner's required matrix has 509 calls: 401 calls across 11 continuous allocation-retaining flows, plus 108 isolated enumeration calls. The isolated group retains all 34 original fixture specifications and 53 original protocol refusals plus three positive steps. It uses model-established preconditions; native setup credit applies only to the 11 retained lifecycle flows.

Each retained flow keeps four allocations for image, owner, system and stat output. Enumeration calls preserve all 4,096 stat-output bytes. Successful fstat publishes the first 144 bytes while preserving the output suffix, owner and system. The observer checks all four complete buffers and their guards. Completion fields used to stimulate enumeration are scripted protocol inputs, with zero actual usercopy calls.

Native success requires 509 attempted and returned calls, three loader attempts, two successful CDLL returns and one admitted load. The two loader controls intentionally refuse an invalid file and refuse after a real successful load. Saved success requires all 509 original observations and lifecycle allocations to replay with zero new loads and calls. Native and saved each run the original complete graph verification, including its two static decoder invocations.

Source-only mode checks the models and synthetic observer controls without loading the graph or launching a process. Its input set is a strict subset of the complete native/saved closure. The CI verifies that subset relation and requires native and saved input maps to be exactly equal. Requirement fields such as `required_retained_allocation_flows` are not substituted for actual call counts.

## Recorded hosted sequence

The independent workflow runs author validation, author controls, CI controls, the source-only model, tool restoration, fresh graph build, native calls and saved replay in that order. All Python entry points use `-I -S -B`. Each command retains its exact argv, source directory, timeout, selected environment, status, exit code, stdout and stderr.

The driver snapshots the whole declared closure, records the checked-out Git identities, and repeats the source and Git checks at the end. Trigger paths cover the actual graph, model, fixture, tool-lock, capsule and CI dependencies. Existing runs are not cancelled when another push arrives, and the workflow has no manual dispatch entry.

Aggregate execution counts are emitted only after every required report passes. The original process-group helper retains the child PID until cleanup. A nonzero exit, timeout or interruption keeps the actual failed stage and partial streams. The always-run archive step compares every member's complete bytes and mode. `ARCHIVE_INTEGRITY_PASS` records archive integrity and retains the original campaign status. If packaging fails, the raw evidence directory is uploaded.

Offline CI controls include two real ordinary Python processes, one exit-7 control and one timeout control. Their complete records are retained through `DIRFD_STAT_ENUM_V1_CI_CONTROL_OUTPUT`. The report-shape fixtures are explicitly synthetic; they check source-only subset handling, rejection of the old graph schema/counts or a larger stack budget, and refusal of call/load/source drift. They execute no HIA compiler, admission gate, subject function or guest.
