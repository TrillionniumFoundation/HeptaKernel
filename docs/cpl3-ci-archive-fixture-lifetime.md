# CPL3 CI archive fixture lifetime

The hosted directory CPL3 workflow completed its native guests and saved
verification, then failed while archiving the combined output directory.
`tools/ext2_dir_cpl3_ci.py` intentionally creates an external symbolic link
for the archive rejection control. That control lived below `ci-controls`,
which is itself inside the final archive's input tree. Leaving the rejected
link there made the enclosing archive reject its own test output.

The control now records the exact link target, mode and relative fixture
path in `rejected-link.json`, retains the original failed command and both
output streams, and removes that one test-created link in a `finally` block.
The internal-link positive control remains a link. The production archive
program, its external-link prohibition, and complete byte/mode/link readback
are unchanged.

`tests/test_ext2_dir_cpl3_ci.py` now reproduces the hosted nesting: it runs
the complete control suite inside an outer archive input directory, checks
the real negative result and retained link description, and then executes
the unmodified archive program against all of that output. All eight test
methods pass, including the new nested archive regression. The retained
test output is in
`validation/cpl3-ci-archive-fixture-lifetime-20261225/regression.log`.

This change repairs CI artifact delivery. Fresh compiler, native-subject
and guest results remain governed by their original workflow stages.
