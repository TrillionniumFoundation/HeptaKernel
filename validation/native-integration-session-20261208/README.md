# Reproduced native integration increments

This checkpoint executes the recovered combined openat/positional workload and
the separate corrected-QEMU page-fault campaign on the integrated source tree.
It retains new executions rather than assigning earlier branch observations to
the combined tree. The dated suffix is UTC; work occurred December 7 in the
user's America/New_York timezone.

- Openat/positional: all six PC/Q35 runs pass their required normal or compiled
  defect outcomes. The two normal guests perform 142 raw captures, 16 native
  openat calls, 36 native positional calls and eight complete open-to-I/O state
  handoffs. Two distinct native defects are detected on both boards.
- Page faults: all 50 runs reach their declared outcomes. The separate corrected
  runtime passes 32 normal/refusal cases; 16 compiled defects and two unpatched
  counterparts are detected. The unpatched error-12 results remain architectural
  failures. Native HIA capture/return and the error-13 oracle are unchanged.
- The Make entry for the openat/positional composition and its CI step are now
  present. YAML parsing and the expanded Make command were checked. Remote
  workflow success is not asserted by this local receipt.
- Full Linux acceptance still exits 2 with HOLD. `full-acceptance.json` contains
  the complete candidate identity and unmet obligations.

`originals.tar.xz` includes the complete two run directories: copied/derived
sources, native objects, guest images, raw byte/frame/state streams, process
receipts, reports and compiler-control artifacts. The archive excludes external
QEMU/compiler installations, whose paths and hashes remain in the reports.
`manifest.json.gz` lists every member and hash. Every member was reopened and
checked after archive creation. Compressed top-level reports are provided for
inspection without extracting the archive. `summary.json` records counts,
source rereads and the exact archive identity.

An initial manual invocation used Python isolated mode for a script whose
documented target uses ordinary `python3 -B`; it failed during import before
creating a campaign directory. That invocation failure is retained in the
summary. The supported Make command then executed all 50 cases, without any
source or acceptance change. The failure is not counted as a guest run.

These components retain their documented bounded profiles. They do not close
the whole Linux rewrite or establish arbitrary user-copy, SMP, device or ABI
coverage.
