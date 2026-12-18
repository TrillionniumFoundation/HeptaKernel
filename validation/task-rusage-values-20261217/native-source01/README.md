# Resource-value native build and ordinary-buffer host source

This increment adds the isolated build/verify driver, an owned-buffer host with
saved-original verification, its opt-in Make fragment and usage documentation.
The root Makefile receives one include. The existing five HIA/resource sources
remain unchanged.

The stack analyzer adds only the two reviewed native instruction forms needed
by this numeric component: exact `div rcx` bytes `48 f7 f1` and `not rax` bytes
`48 f7 d0`. The stack bound, margin, reserve, control-flow and register checks
remain unchanged. Division exception freedom is not claimed by stack analysis.

Actual qualification here is source-only: 91 checks, 12 Make dry runs, 12 shell
syntax checks and independent full-source review. The archive retains the exact
original source, checker, reports, stdout/stderr/exit records and peer records.
Synthetic saved-observation fixtures validate record checking and are not native
observations. The proposed 142 calls and graph dimensions are planned gates.

Actual compilation, complete three-export stack measurements, ordinary-buffer
calls, saved-original replay and a measured execution budget remain pending.
No real task accounting, getrusage/wait4 routing, user-memory behavior or full
Linux acceptance is qualified by this source release. Full Linux remains HOLD.
