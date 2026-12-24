# Bulk adapter R2: preserved original failure

PREP completed with authoritative exit code 0. The subsequent original SOURCE16 job completed with exit code 1: 14 methods returned OK and 2 returned ERROR, with 0 assertion failures. The errors are retained exactly in the private report and stderr: test_11 accessed the absent nested lock key `linux`; test_12 accessed an absent per-file `commit` key. All 16 methods remain in the historical record.

The original 50-source tuple and its PREP/SOURCE before-and-after identities are unchanged. The four generated JSONL outputs contain 24,048 observations, 1,152 goldens, 432 refusals and 976 domain observations. Those outputs do not make the failed suite a pass. Their complete SHA256, version, mode and single-link metadata were checked twice; 54,183,530 bytes of bodies remain untransferred by this collector.

Both stages preserve 13 original durable files, complete stdout/stderr, authoritative terminal responses and the original root-issued envelopes. Complete original reports, manifest, selection, future request and traceback bytes are preserved in private version-bound captures. Wide numerical tokens are not reconstructed from JavaScript Numbers.

Public JSON reports are labelled lexical path projections with every original numeric token retained. The stderr projection changes only the private path prefix and adds an explicit provenance header; its original identity is retained. Passing the collector's fidelity checks verifies this failure record, not SOURCE16 qualification.

The earlier R1 PREP failure remains separately referenced. The R3 fix and any subsequent execution belong to a fresh tuple. This map proposes historical evidence only, with no live source edits, producer restart, native execution or main write.
