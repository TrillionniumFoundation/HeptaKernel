# Frozen rational source delivery

Status: **SOURCE ONLY; no HIA compiler or native execution has occurred.**

This packet contains the HIA implementation, exact LP64 contract, full fixed
Linux reference sources, standalone reference header, independent finite
fraction-error fixture, a source/count data review and the two-compile method.
The full contract is in
`compatibility/linux-rational-best-approximation-abi.json`; the component
explanation is in `docs/linux-rational-best-approximation.md`.

The execution environment switched offline after the HIA source and upstream
files were materialized under `/tmp/heptakernel-rational-8180-01`.
Remaining complete source texts were sealed directly as Git blobs, then fetched
and checked byte for byte. The packet does not imply that all listed files
already existed in the offline filesystem.

ROOT already retained the HIA source and three compile materials at checkpoint
`a80410b24b24806c37e3a2ee0310dd680e4d6b0d`. Before local compilation, hydrate
the method into `compile_once.py` and the frozen HIA into
`source/src/linux_rational_best_approximation.hepta.in` in that task root,
verify full identities and fresh output/preflight requirements, and obtain ROOT's
exact execution admission. The retained compile plan supplies the prospective
request and original compiler identity. A native method must subsequently bind
the actual compiled object; `native-plan.json` is intentionally not an
executable subject request.

The planned fixture has 78,128 candidate calls, 25,872 original-Linux reference
tuples and 12,784 independently enumerated mathematical cases. None is recorded
as passed. In particular, full-u64 unsigned compatibility includes the fixed
Linux twice-term wrap behavior; it is separate from a finite exact-error optimum
check. The original function and KUnit bodies, source relation, all own
convenience-read errors and explicit limitation statements remain present.
No periodic task, runtime guest, previous blocked workflow or Git ref is invoked
by this delivery.
