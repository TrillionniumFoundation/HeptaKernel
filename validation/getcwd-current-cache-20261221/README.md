# Explicit current102 publication and ordinary guest interfaces

This increment adds a separately managed 102-object cache and an explicit
consumer for the original twelve ordinary disk-init cases. The default build
and existing 82-target matrix retain their original interfaces.

The cache requires four independent build/verify CLI stages, pins completed
child reports before later stages, and atomically selects a revision only
after final complete readback. Failed stages, damaged-cache checks and process
termination records are retained. Nineteen cache process tests passed using
explicitly fake compiler/proof fixtures and actual host lifecycle tests.

The ordinary consumer calls the unchanged original program, case runner,
machine runner and full memory oracle. Its independent view binds the actual
current image and full transport report, with complete source/tool/argv/QMP
and artifact checks. Sixteen synthetic boundary tests passed. The successful
ordinary cohort expects 308 syscalls/returns and contains no getcwd calls.

Independent reviews found and the final code fixes missing/malformed cache
request recovery, absent direct-child interruption status, and both isolated
Python entry imports. A follow-up cache review confirmed the fixes. The
new guest consumer's full ordinary execution is a separate qualification.

report.json records the actual interface commands, their complete streams,
and the earlier observed unit-test command completions. Those earlier test
entries are observations of tool completions, not hashes of raw stdout files.
No HIA compilation, native image verification or guest was performed by this
interface check. Actual fresh-source and transport evidence is separate.
