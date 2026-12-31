# Atomic64 core compiled-build checkpoint

This checkpoint preserves the first successful builds of the 23-interface
HIA atomic64 core. The correct source and two intentionally incorrect sources
were each compiled twice by the admitted kernel compiler. All three builds
passed exact-object, public-export and locked-CAS checks.

It records **6 HIA compiler invocations, 0 C oracle compilations, 0 native
subject calls and 0 guest executions**. Behavioral testing is pending.

The complete archive is `build-complete.tar.xz`:
230,256 bytes, SHA-256
`f7f0c98eb06051ecd7c0442e7067df70354e40b70b631b5a37e890a3a8c697db`.
Its index is `build-complete.index.json`:
30,618 bytes, SHA-256
`de37be53855e739f4fbe0e65dfc1a1a156adbed08f8deed50b32e6e8389fc5cf`.

All 124 original files, totaling 18,181,861 raw bytes, were read back with
exact names, modes, sizes and SHA-256 digests. The complete XZ stream was also
consumed. The archive contains the source/Make/reference inputs, both wrong
sources, all three build directories including every compiler qualification
artifact, six compiler streams, object/library/text outputs, original process
records, the operation runner and the distinct r2 compiler-restoration report.
It contains no later native-driver work.

The three original build reports and original operation report are also
provided separately. Their paths identify the actual local campaign; they
have not been rewritten to mimic a different execution location. The data
can be extracted to a new directory with a standard tar/XZ reader. Extraction
does not run any saved program. Verify the fixed archive identity first and
use the index for per-file identity and mode checks.

`seal-build.py` is the exact data-only sealing/readback program used here.
It performs zero new compiler, subject or guest executions. General Linux
qualification and production-runtime adoption remain open.
