# Runtime matrix scheduling

The 93-object candidate retains all **85** Make targets. An independent source
review at `d7f8a4e5eea01d8d0ba0beafd2dfec0ea4ad7341` checked 151 direct and
critical dependency files and 89 distinct output roots. It found no cross-target
equal or parent/child output paths, fixed QMP/TCP endpoints, or in-place changes
to original runtime objects. The exact inventory and Make arguments are retained
in [the review record](../validation/runtime-ci-parallel-review-20261213.json).

The workflow runs `test-disk-init-runtime-cache` first and alone, then runs the
remaining 84 targets in one `make --output-sync=target -j2` invocation. Both use
the same 13 compiler inputs. The second invocation verifies the selected cache
again; it does not force a rebuild. Target-level output synchronization keeps
structured records from each target together.

| Group | Targets | Source-level isolation |
| --- | ---: | --- |
| Bindings, resources and stack checks | 18 | Altered image copies in independent output directories |
| Ordinary native host components/callers | 39 | Separate compiler, library, observer, trace and report files |
| QEMU campaigns | 26 | Private guest images and communication channels |
| Pure reference | 1 | Independent report directory |
| Runtime cache | 1 | Serial, locked repeat-build preserving original publication |

Twenty-five guest targets use socketpair/pass_fds runners. Arena-entry uses
stdio and an independent cwd. ext2 fixture writes and rebuilt refusal observers
stay inside their target/case roots. Stack decoders use unique temporary
directories. Source files and compiler inputs must remain fixed, and no
force-rebuild may run concurrently.

The cache parser and repeat-build forwarding now include the missing compact
compiler parameter, fixed in `20a8fd45`. Its eight mandatory boot/fault proof
rejection controls remain. The job limit is 180 minutes after the original
87-object campaign reached the 90-minute boundary before finishing. No target,
compiler lock, stack policy or per-case deadline is removed or weakened.

This is a scheduling design supported by source review. It provides **zero
parallel execution credit**. The subsequent complete native/guest run must
establish the outcome under actual CPU, memory and I/O contention. No speedup
or successful parallel run is presumed.
