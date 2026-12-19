# Rolling clock static input preparation — source stage

This packet defines a new bounded file preparation program. It does not run the rolling clock checker, parse or execute HIA, or invoke any project method. The preparation program and its frozen command have not been invoked.

## Fixed files and separate directories

The program is `tools/prepare_net_tcp6_rolling_clock_static_inputs.py` at Git blob `4e899cbaa0233d3616edfd02b948a0163eba390c`. Its frozen plan is `frozen-preparation-plan.json` at `cd80cdf1efbc9d22b1b38b9400e620ecc2d320b0`.

The source staging directory is:

`/tmp/heptakernel-8180-tcp6-rolling-clock-preparation-r-01/source-data`

It must contain exactly 13 regular data files: the ten pinned source/document roles, the new static checker, its input manifest, and its frozen recipe. Together these files contain 470,700 bytes. Each complete file identity is recorded in the plan. The control directory also contains the complete preparation source and plan as ordinary data files; these two files are not part of the 13 copied files.

The destination is:

`/tmp/heptakernel-8180-tcp6-rolling-clock-static-r-01`

The destination must not exist before preparation. Its input files are created exclusively, with mode 0600, in newly created 0700 directories. Existing files and earlier scenes are not overwritten. The preparation report directory and process streams reside in the separate control directory.

## Reads, copies, and file identity

All 13 staged files must pass complete identity verification before the first destination write. Private data paths reject symlink components, nonregular files, multiple hard links, inappropriate modes, and oversized files. Reads compare the pre-open inode with the opened descriptor, use O_NOFOLLOW and O_NONBLOCK, and retain a complete stable stat before and after each whole-file read. Stable stat values are exact decimal strings for device, inode, link count, full mode, size, mtime_ns, and ctime_ns. Access time is deliberately excluded.

After copying, the program reads the 13 destination files completely and compares the complete bytes and identities with the staged originals. It then reads all 13 source files and both control files again, reads all 13 destination files again, and reads all four host files again. The planned report therefore retains 15 source/control afterreads, 13 destination afterreads, and four host afterreads. No timestamp or inode is converted through floating-point arithmetic.

The four host invocation paths are Bash, timeout, env, and Node. They are read only as files. Runtime path aliases may resolve to canonical files: the program records both paths, checks every canonical path component, and requires a regular single-link executable file. The resolved path and whole identity must remain unchanged. This host-only alias handling does not relax the no-symlink rule for private data.

The new static output directory and both static process stream paths must remain absent. Preparation does not create them.

## Bounded future command and failure custody

The frozen plan specifies a clear-environment CPython invocation with isolated/no-site/no-bytecode flags. The preparation process has a 60-second outer work limit and a 5-second termination grace, plus bounded address space, CPU time, output size, file size, and open-file count. It performs no subprocess calls. Node --check is not part of this preparation.

A future invocation requires a distinct ROOT gate after complete source/plan and materialization review. An initial dispatch, terminal, any real session identifier, complete stdout and stderr, and the complete preparation or failure report must be retained. Failure or uncertain dispatch consumes that attempt; the method does not retry. Partial destination files are preserved. Redirect-created stdout/stderr modes must be recorded as observed rather than assumed to be 0600.

The unpublished 17,056-byte draft was never invoked. The final source adds four admission edits: pre-open regular-file/size/mode checks, O_NONBLOCK, and exact pre-open/opened inode comparisons for private and host reads. `author-source-delta.json` records all four literal edits and complete forward/reverse equality.

## Scope and current status

The fixed rolling checker remains Git blob `d73adbc8b6239d205ca932b560ebe4fe77cfc086`; its source packet is `static-01/READY.json` at `bb0ff58040316bc5aba4ef8db7a5691e4973df26`. Preparation neither evaluates its source nor changes its input contract.

At this source-stage freeze: preparation calls 0, Node syntax calls 0, rolling checker calls 0, HIA calls 0, compiler calls 0, native/device/guest calls 0, old method calls 0, and Git ref writes 0. A subsequent permission to materialize ordinary control/staging files is separate from permission to invoke this preparation program. No host, HIA, hardware, clock lifetime, or runtime qualification is established by this packet.
