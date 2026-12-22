# Explicit owned-current build and publication

`make disk-init-getcwd-owned-current` builds the 102-object candidate in its own
managed cache. It uses the same thirteen compiler arguments as the source
builder and defaults to `build/disk-init-getcwd-owned-current`. Set
`DISK_INIT_GETCWD_OWNED_CURRENT_OUTPUT` to choose another cache directory.

Each revision executes four isolated Python commands in this order:

1. Build the original native 101-object chain, owned caller and current image
   with `build_disk_init_getcwd_owned_current.py`.
2. Reexecute that builder's `--verify-only` entry on the saved source report.
3. Run `check_disk_init_getcwd_owned_current_transport.py` on this revision's
   image report, including the complete current-image verifier, all 29
   transport bindings and all four stack proofs.
4. Reexecute that checker's `--verify-only` entry on the saved transport report.

The separate interpreter processes preserve the source builder's strict
dependency inventory. Importing the extra transport modules in the source
builder's own process would change that inventory. The publication wrapper
does not import either verification module or alter their globals.

All four stages share the default runtime's process cleanup implementation.
Each stage starts a new session. Normal completion, failure, timeout and Python
interruption stop that process group before reaping the leader; an already reaped leader cannot authorize a
later group signal. The wrapper records both its timeout/interruption result
and the actual child exit code. The cleanup helper is bound in the cache's
source inventory. A child that creates a separate session is outside this
bounded cleanup policy.

## Publication contract

The cache format is `heptakernel.disk-init-getcwd-owned-current-cache.v1`.
Each revision has the distinct
`heptakernel.disk-init-getcwd-owned-current-revision.v1` report. It binds the
actual source-build and transport reports, their shared image-report identity,
the complete command and stream records, and the actual ELF32/ELF64 outputs.
It does not create a legacy runtime report or change object counts for an old
consumer. The source build's compiler arguments must match the request.

Publication holds an exclusive cache lock. New revisions use fresh directories;
failed commands and previous revisions remain available. Only after all four
commands and final byte readback pass does an atomic `current` symlink switch
select the new revision. Stable links expose:

| Cache path | Selected artifact |
| --- | --- |
| `report.json` | New revision report |
| `image-report.json` | Actual 102-object link report |
| `transport-report.json` | Actual transport proof report |
| `kernel.elf` | ELF64 linked image |
| `kernel-multiboot.elf` | ELF32 boot image |

Existing ordinary files or unexpected links at these paths are refused.
The old `disk-init-runtime` cache is a different format and cannot be reused
as this cache. Cache hits rerun both original saved-report CLI verifiers before
returning an existing revision. A failed cache check is recorded in its own
verification directory; a replacement build must pass all four commands.
Missing or malformed cached requests and missing revision files also produce
a retained failed verification before a fresh replacement is attempted.
A valid but different request records a cache miss and starts a new revision.

Each completed child report is pinned before any later command. Subsequent
commands record those input identities and reread them before and after
execution, so a source report changed after its verifier passed cannot be
published with a later proof. Publication failures retain failure.json in
the unfinished revision. Every command has its own process group; a timeout
or interruption terminates that group, including descendants left after the
interpreter exits, and retains the actual direct-child exit and log records.

## Saved revision verification

An existing new-format revision can be checked without compiler arguments:

```sh
python3 -I -S -B tools/ensure_disk_init_getcwd_owned_current.py \
  --runtime-report /absolute/cache/revisions/REVISION/report.json \
  --verification-output /absolute/new-verification-directory
```

If `--verification-output` is omitted, a unique directory is created below
`build/disk-init-getcwd-owned-current-verification`. The Make target accepts
`DISK_INIT_GETCWD_OWNED_CURRENT_REPORT` for this mode. A legacy runtime report
is rejected before either child verifier starts.

These commands compile or verify the explicit image and run no guest. Reports
keep runtime, guest, default-runtime and unified mixed-profile qualification
false, with full Linux acceptance `HOLD`. The current owned-getcwd guest
campaign and the broader fixed disk-init workload require their own evidence.
`make all`, the original build wrapper and the 82-target matrix keep their
existing input contracts until those consumers are migrated explicitly.

## Ordinary twelve-case guest consumer

The new ordinary consumer keeps the original program generator, machine runner,
case runner and complete memory oracle unchanged. Its input view has the separate
owned-current-observer-view schema and explicitly binds the new physical layout,
all three active bridge call paths and a completed full transport report.
It accepts the actual image and transport reports through separate arguments:

```sh
make test-disk-init-getcwd-owned-current \
  DISK_INIT_GETCWD_OWNED_CURRENT_IMAGE_REPORT=/absolute/cache/image-report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_TRANSPORT_REPORT=/absolute/cache/transport-report.json \
  DISK_INIT_GETCWD_OWNED_CURRENT_TEST_OUTPUT=/absolute/new-ordinary-test \
  QEMU=/absolute/qualified/run-qemu \
  QEMU_BINARY=/absolute/qualified/usr/bin/qemu-system-x86_64
```

Both report arguments are mandatory. This avoids accidentally pairing a saved
revision with another cache's default reports. The transport verifier checks
that both refer to the same actual image before a guest starts. The fixed QEMU
wrapper, binary, loader, libraries, manifest and complete actual argv are bound.

The original twelve cases cover PC/Q35 normal and refusal paths, low memory and
module overlap. Four successful programs are expected to complete 308 ordinary
syscalls and 308 returns. This program does not issue getcwd syscall 79; owned
getcwd behavior remains a separate guest cohort. A completed ordinary report
requires all twelve actual boots, complete QMP/register/memory observations and
unchanged source and tool inputs. Its saved replay recomputes the original full
oracle in a temporary directory and rechecks every retained artifact:

```sh
make verify-disk-init-getcwd-owned-current \
  DISK_INIT_GETCWD_OWNED_CURRENT_TEST_REPORT=/absolute/new-ordinary-test/report.json
```

The offline CI exercises synthetic boundary fixtures and isolated CLI imports.
It does not run the twelve guests or supply their qualification.
