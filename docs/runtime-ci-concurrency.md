# Runtime matrix scheduling

The 94-object candidate retains the preceding **85** Make targets and adds three
exit-publication and syscall-stack targets, for **88** in total. An independent source
review at `d7f8a4e5eea01d8d0ba0beafd2dfec0ea4ad7341` checked 151 direct and
critical dependency files and 89 distinct output roots. It found no cross-target
equal or parent/child output paths, fixed QMP/TCP endpoints, or in-place changes
to original runtime objects. The exact inventory and Make arguments are retained
in [the review record](../validation/runtime-ci-parallel-review-20261213.json).

The extension at `7097cca836e8940272476f3fd24f84ad8ceb1cf8` uses three new,
nonoverlapping target roots: exit-publish-host, exit-publish-binding and
syscall-exit-stack-controls. The first uses independent host allocations and
child processes; the two static campaigns write altered copies beneath their own
roots. All original images, objects, sources and compiler inputs stay read-only.

The workflow runs `test-disk-init-runtime-cache` first and alone, then runs the
remaining 87 targets in one `make --output-sync=target -j2` invocation. Both use
the same 13 compiler inputs. The second invocation verifies the selected cache
again; it does not force a rebuild. Target-level output synchronization keeps
structured records from each target together.

| Group | Targets | Source-level isolation |
| --- | ---: | --- |
| Bindings, resources and stack checks | 20 | Altered image copies in independent output directories |
| Ordinary native host components/callers | 40 | Separate compiler, library, observer, trace and report files |
| QEMU campaigns | 26 | Private guest images and communication channels |
| Pure reference | 1 | Independent report directory |
| Runtime cache | 1 | Serial, locked repeat-build preserving original publication |

Twenty-five guest targets use socketpair/pass_fds runners. Arena-entry uses
stdio and an independent cwd. ext2 fixture writes and rebuilt refusal observers
stay inside their target/case roots. Stack decoders use unique temporary
directories. Source files and compiler inputs must remain fixed, and no
force-rebuild may run concurrently.

The cache parser and repeat-build forwarding now include the missing compact
compiler parameter, fixed in `20a8fd45`. The original eight boot/fault proof controls remain and four syscall-exit
proof controls are added, requiring twelve in total. The job limit is 180 minutes after the original
87-object campaign reached the 90-minute boundary before finishing. No target,
compiler lock, stack policy or per-case deadline is removed or weakened.

This is a scheduling design supported by source review. It provides **zero
parallel execution credit**. The subsequent complete native/guest run must
establish the outcome under actual CPU, memory and I/O contention. No speedup
or successful parallel run is presumed.
