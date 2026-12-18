# Fresh finite integer and byte hash validation

This source package defines one new validation attempt for each of two unexecuted components. The original local plans were never materialized or launched. The old executor is offline. These jobs use separate fresh GitHub-hosted Ubuntu 24.04 runners and do not claim continuity with that executor.

| Component | Complete expected stdout | Planned HIA returns | Expected fingerprint |
| --- | ---: | ---: | --- |
| Integer hash | 360 bytes | 479,625 | `5436f0118631dc59` |
| Checked byte jhash | 203,120 bytes | 60,360 | `299bdae3f639413c` |

The byte total separates 60,312 legally backed returns and 48 explicitly separate raw FFI probes. Its stdout includes all 4,032 case records and the final summary. The integer fixture observes the entire machine return even for its logical u32 export.

## Inputs and execution

`request.json` fixes every selected source, corrected fixture, reference header, complete expected output and metadata hex, the runner, three historical data/helper inputs, and all sixteen immutable compiler archive parts. The source runner independently checks those pins. The original restorer only verifies and copies saved compiler data; it invokes no historical subject.

The new host Python, GCC, cc1, assembler, collect2 and linker files are observed in full before execution and rechecked afterward. GCC's resolved filename must agree with the selected versioned libexec directory. No package installation, compiler information query, old guest run or old native test is part of this workflow.

Each component has a maximum of two HIA compilations, one GCC build and one native invocation. Both complete compiler outputs must agree. The runner checks the complete canonical ELF, independently predicted metadata and all linked HIA text and metadata, then compares complete native stdout before reading its summary. First failure stops that component. The other independently started matrix job may continue and preserve its own originals.

The wrapper uses the unchanged original subreaper/pidfd owner functions. Per-command limits are 120 seconds for each compiler and 60 seconds for GCC/native. The wrapper has a 480-second outer deadline and reserves cleanup time. Child limits include 120 CPU seconds, 2 GiB address space, 8 MiB output per file and no core dumps. Admission charges complete selected physical files and output files, plus a 32 MiB reserve, within 128 MiB; it is not a filesystem quota or a complete runner SDK closure claim.

## Activation and original evidence

`activate-workflow.yml.in` is an inactive exact workflow source. Its later publication to `.github/workflows/hia-hash-components-once.yml` is the activation step. The workflow is triggered only by a push changing that exact path on `codex/hia-shared-vm-8180`; it has no schedule. It refuses GitHub run attempts after the first. Completed, started or unknown component invocations are never replayed as this campaign.

The complete output scene is uploaded even on failure. A separate data-only reader prints complete `report.json`, `subject.o` and `native` in ordered 12,288-byte raw chunks with whole-file and per-chunk identities. Each of these three files must be at most 8 MiB for log transfer. Missing, oversized or incomplete log transport cannot qualify a component; the artifact remains the full-scene record. An oversized detailed report is retained as `report-overflow.json` and the bounded main report explicitly fails.

The saved-log parser has four synthetic roundtrip controls and twelve mutation refusals. These exercise data transport only; they are not HIA, C, native or guest results. The independent saved-byte linked checker will read only new outputs from this campaign.

Source review and mathematical expectations are not execution evidence. No new compiler, GCC, native or guest invocation has been made by publishing this inactive source package. Neither hash component is integrated into the default kernel by this work. Whole-kernel and full-Linux acceptance remain open.
