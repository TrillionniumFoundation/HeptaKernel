# Earlier WIP checkpoints

The initial `1f952675973458715660cd397723ba64ef5b822e` checkpoint preserved
uncompiled HIA source during execution-environment recovery. Later checkpoints
added the independent oracle and host report. Those staged statuses are
retained in Git history and are superseded by the actual qualification in
[README.md](README.md), including original host/device archives and independent
review. Whole-Linux acceptance remains HOLD; non-atomic fragment reassembly
and socket ABI remain outside this implementation.
