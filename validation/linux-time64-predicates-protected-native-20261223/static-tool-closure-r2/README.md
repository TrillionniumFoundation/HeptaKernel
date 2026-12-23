# Protected time64 runner: static linker tool closure

This packet contains the production source change and its complete pure source/data
control history. It does not provide new native or protected-page execution.

The protected runner reads the retained version-2 static-link report, checks its
exact ld/nm identities (path, byte length and SHA-256), and adds both tool paths
to the existing complete byte/mode snapshot. Missing, changed or extra identities
are rejected. Version 1 retains its prior behavior. All other 35 runner functions
and the original 10 controls remain byte-for-byte unchanged. Seven new temporary
file controls exercise the change.

## R1 failure, retained unchanged

The original controls-r1 job ran 17 methods and failed seven cleanup paths.
Its outer auditor attributed relative os.open(entry.name, dir_fd=topfd) calls
from shutil cleanup to the project cwd. Its report, command and all inner/outer
streams remain, together with the exact remaining temporary files. This is an
auditor failure, not a passing production qualification.

## R2 source/data result

The unchanged 17 controls passed once in controls-r2. Only the outer auditor
changed. It pins complete live shutil.py, binds the unique _rmtree_safe_fd call,
checks the actual caller frame, supplied topfd, raw entry name and flags, resolves
the actual directory descriptor, checks directory device/inode identity, and
requires the resulting target under this run's temporary root. It neither
replaces os.open/shutil nor skips cleanup.

The R2 report retains all 25 actual raw/resolved fd-relative attributions.
All 87 source bytes/modes and the pinned stdlib file match before and after.
There were 43 actual project reads and 42 imported project modules; the
conservative AST closure contains 43 modules. Each actual control process
records one normal stdlib ctypes process-handle initialization and zero
subject loads or calls.

## Evidence and scope

raw-evidence.tar.xz includes the complete source tree, both preparation trees,
the R1 failed controls and preserved residuals, the R2 successful controls, six
original durable job directories and the first packaging failure, original tool
replies, exact auditor deltas,
the complete pinned stdlib source and this packet's pure-I/O driver.
manifest.json maps every member to its original path and byte/mode identity.
readback.json records complete member-by-member readback and an unchanged
second read of every original tree. No archive member is executed.

summary.json keeps the failed and passing cohorts separate. Synthetic tool
files are data fixtures. There are no new compilers, decoders, gate calls,
subject loads/calls, protected-page execution, privileged actions or guests.
The future combined six-component/alias/protected execution closure is separate.
Historical preparation-time status fields and the original R1 failure remain
unchanged.
