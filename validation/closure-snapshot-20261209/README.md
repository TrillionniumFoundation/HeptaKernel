# Mechanical closure snapshot after retained native integration evidence

`make full-acceptance` actually ran against a fully hydrated working tree and exited **2**, with status **HOLD**. The adjacent original stdout/stderr and normalized report are retained. The candidate input digest is recorded in `execution.json` and the report; this is mechanical inspection, not independent qualification.

All 1,477 candidate input files were readable. There are **no candidate input problems and no evidence path/hash problems**. The checker counted **310 HIA source files**. Target assembly/glue remains listed explicitly in the report.

The full-Linux obligations remain open: **17 aggregate gates**, **347 source-family obligations**, and **all 422 complete syscall obligations**. Separately, the coverage ledger describes bounded implementation progress for 20 syscall rows and leaves 402 rows `NOT_IMPLEMENTED`; bounded progress is not complete syscall qualification and is not a Linux-completion percentage. Source-family counts are arch 21, drivers 144, fs 76, kernel 22, mm 5, net 66 and security 13.

`inventory_complete` and `full_rewrite_complete` remain false. These results preserve the historical closure report and do not replace it. A later source change requires its own candidate identity; this snapshot describes only the input digest recorded here.
