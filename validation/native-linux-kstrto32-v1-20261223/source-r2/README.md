# Linux kstrtouint / kstrtoint source qualification, R2

The one root-issued source job `1a2a5f64811-d253-17922` completed with exit 0. All 22 original controls passed; 32 declared files retained their full bytes and modes, and the auditor loaded five project modules. The ordinary source-only interpreter recorded 18,670 corpus rows, 880 literal observations, 62 semantic mutants, 16 parser refusals and 9,997 property rows. No compiler, decoder, gate, native load/call, guest or workflow was executed.

Both exports preserve the pinned Linux parser order: u64 overflow, tail validation, signed64 admission where applicable, then the exact uint32/int32 range and four-byte little-endian publication. Source qualification does not establish compiled behavior.

The original report and inner streams are copied byte for byte. Calls 29,606 and returns 29,603 remain unchanged; the two explicit fuel refusals and the checked-load mutant are preserved. The runtime created 12 durable files because the issued source request omitted stdin. The first attempted 13-file batch and the explicit missing-stdin response are retained as collector diagnostics, not source failures.

Five raw JSONL files contain 29,625 rows and 100,685,961 bytes. The complete mutant and parser streams are included here. The larger corpus, golden and property streams remain at the exact host paths listed in `qualification.json`, with complete identity/mode metadata; their raw archive is pending. No source or control was rerun to collect these records.

R1 remained unexecuted. Static review found the preparer incorrectly refused two intentional delete-store mutants; R2 permits only those two exact label/function/original-store triples. The frozen source/control corpus is unchanged.
