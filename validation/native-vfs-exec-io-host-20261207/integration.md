# Independent artifact readback

The original nine completed host source/document/evidence files are preserved
exactly as frozen. The additional `root-readback.py` uses only Python standard
library readers. It does not import project modules, compile HIA, load native
code, execute a target or run a VM.

The recorded `--live` invocation verifies 505 payloads plus the manifest, all
17 retained object/shared-object text pairs, the complete unchanged 38-function
I/O closure and exact recorded adaptations of the entry and two pin predicates.
It hashes all 29 recorded host inputs and four host tool files. It independently
parses every tag/length record in the failed guest capture, confirms the process
exit 35 and empty I/O observation file, and assigns zero qualified guest credit.

The 3195 differential cases, 30 protected-memory calls, 11 compiled controls and
432 inactive-pin Linux comparisons are previously completed host results. The
root artifact review adds zero native calls and zero VM runs. The attempted
guest remains FAIL; the pending fixture change was not applied and five
unfinished guest files remain archive-only. Automatic safety review restricted
further work on that branch to artifact inspection. No main Make/CI integration
is claimed or added by this publication. Full Linux acceptance remains HOLD.

Reproduce the portable archive checks with:

```sh
python3 -I -S -B validation/native-vfs-exec-io-host-20261207/root-readback.py
```

Add `--live` only where the original recorded input/tool paths are available.
