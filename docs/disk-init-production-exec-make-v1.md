# Make entry points for the HIA private exec components

Use a fresh output directory for each new native qualification:

```sh
make disk-init-production-exec-v1-all \
  DISK_INIT_PRODUCTION_EXEC_CORE_COMPILER="$TASK/toolchains-v2/profiles/core/native-compiler-rebuilt-2" \
  DISK_INIT_PRODUCTION_EXEC_VIEWS_DIR="$TASK/toolchains-v2/profiles/views" \
  DISK_INIT_PRODUCTION_EXEC_DISJOINT_DIR="$TASK/toolchains-v2/profiles/disjoint" \
  DISK_INIT_PRODUCTION_EXEC_OUTPUT="$TASK/new-production-exec-qualification"
```

The target checks vector source derivation, builds and tests the vector owner,
builds and tests the complete private FD/ELF/stack plan, then replays both saved
observation sets. The plan build depends on the completed vector build.
Parallel Make jobs share that read-only result.

| Target | Operation |
| --- | --- |
| check-disk-init-production-exec-vectors-v1 | Compare the complete derived HIA source |
| build-disk-init-production-exec-vectors-v1 | Compile and qualify the vector owner |
| test-disk-init-production-exec-vectors-v1 | Build and execute the native vector campaign |
| verify-disk-init-production-exec-vectors-v1 | Replay an existing vector campaign |
| build-disk-init-production-exec-plan-v1 | Build vectors and the complete combined graph |
| test-disk-init-production-exec-plan-v1 | Build and execute the combined campaign |
| verify-disk-init-production-exec-plan-v1 | Replay an existing combined campaign |
| disk-init-production-exec-v1-all | Both native campaigns and their saved replays |

The verify targets read an existing host report and write a fresh replay.
Override DISK_INIT_PRODUCTION_EXEC_VECTORS_HOST,
DISK_INIT_PRODUCTION_EXEC_PLAN_HOST and the corresponding _REPLAY variables
to select saved campaigns. Python and retained source/artifact dependencies
are required; compiler arguments are not needed for these two targets.

All original source, compiler, metadata, complete-buffer and stack checks
remain active in the component scripts. Exact layouts and scopes are in
docs/disk-init-production-exec-vectors-v1.md and
docs/disk-init-production-exec-plan-v1.md. The default runtime image and
syscall routing are selected by their own build targets.
