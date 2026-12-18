# First combined ten-component ordinary HIA build

The unchanged primary manifest and builder passed the first `HIA_LIBRARY_COMPONENTS=all` invocation. Original terminal `15c104` exited 0. All 20 compiler calls exited 0 with empty stderr, producing 10 objects, 20 exports, two imports and three external CALL relocations: 53,048 object bytes, 37,622 text bytes and 7,360 metadata bytes.

[The original report](report.json) and [execution receipt](original-execution.json) retain this invocation. [The independent saved-data review](saved-result-review.json) compares every object, stdout pair, source copy, text section, metadata section and relocation record to the fixed manifest, and rechecks the 14 initial files and five host tools.

[The archive manifest](archive-manifest.json) covers all 79 original files and 17 directories. [The complete Base64 archive](original-scene.tar.gz.b64) reconstructs the 232,139-byte gzip with SHA256 `13c2cc2ea491994392d0f665d23e96e2af68bbe877b049087241177ad560ae28`. Every archived member byte and mode matches the retained original. [The data method](review-and-seal.py) and [its execution](review-and-seal-execution.json) are retained. Review and archival made no compiler, native or guest calls.

This closes the pending current-primary all-ten ordinary build. The historical eight-component result and unexecuted nine-component request remain preserved. Kernel callers, IRQ/SMP, other architectures, guests, workloads and full Linux acceptance remain separate obligations.
