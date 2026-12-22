# current102 provenance v2: source and small-byte evidence

This evidence qualifies the separate prototype's source derivation and short
fixtures. It contains **zero native compilations, zero complete-image verifier
runs, and zero guest executions**. It is not a runtime cache or promotion.

| Record | Observed result and scope |
| --- | --- |
| Root `summary.json` and `commands.json` | First logged author/source checks and 30-test run. Direct pins and new source artifacts were reread unchanged. |
| `r2/failure.json` and `r2/failed-capture.py` | A provenance-capture attempt failed before starting tests: it incorrectly assumed every direct pin was also imported. The missing builder source caused a KeyError. No PASS report was produced. |
| `r3/summary.json`, `r3/command.json`, and complete test streams | First complete source-attribution run: 30 tests pass in 25.230 seconds. All 273 captured source files, including 238 loaded repository modules and every direct pin, plus the Python executable were reread before/after. |
| `r4-fd-gap/` | Actual pre-fix gap: pre-opened integer FD returned 40 bytes while zero inputs were captured. Exact runtime, original fixture, manifest, and reproduction are retained. |
| `r5/summary.json`, `r5/command.json`, and complete test streams | Corrected old-cohort run: 32 tests pass in 38.653 seconds. All 273 source files plus Python are reread; integer FD opens reject, sealed Path reads and private scratch writes pass. |
| `r6-81ce/` | Preserved intermediate published-six-del cohort: 32 prototype controls pass in 30.801 seconds. |
| `r7-6ffd/` | Final current-source cohort: 32 prototype controls pass in 28.038 seconds and 10 published receipt controls in 0.049 seconds; 274 source files / 238 loaded modules and Python are reread unchanged. |
| `source.diff` | Complete reversible author diff for the 28 derived source units. |
| `capture.py` | Reproducer for the complete source-attribution run; output must be a new directory. |

Run the latest capture from the repository root with a fresh output path:

~~~sh
python3 -I -S -B validation/current102-provenance-v2-source-20261222/capture.py --output /tmp/hepta-provenance-v2-new-run
~~~

The 27-node fixture's original recursive binder visits provenance bodies 378
times; the new qualification visits 27 and its private binder visits zero.
The external-reader fixture executes 23 unchanged readers in each phase and
rereads all 52 original inputs at completion. These are small-byte fixture
observations, not kernel execution or a native performance comparison.

The default source cohort is 6ffd63cc13385fa92c747b0a668727c687c38755.
Original 3db and intermediate 81ce sources are preserved in their cohort directories.
The source manifest records actual transitive helper bytes. New main commits or
the separately proposed six-del lifetime cohort require their own provenance;
these records are not silently retargeted.

See [the prototype review](../../docs/current102-provenance-v2-prototype.md) for
the per-node obligation table, reader and snapshot constraints, remaining strict
differential campaign, and the reset / signal-9 failure limitations.


The input observer covers reviewed complete Path readers and audited opens. It
does not claim global interception of os.read, mmap, or pre-existing file-object
reads. Actual full-image reader/subprocess coverage remains unqualified.

The final external-reader fixture executes 46 original reader calls across its
two phases. The 10 released receipt tests use actual files; outer-projection
controls use expected-refusal mocks and do not qualify the full predecessor or
images. Old 22-reader/9.13-GB estimates remain historical 3db analysis.
