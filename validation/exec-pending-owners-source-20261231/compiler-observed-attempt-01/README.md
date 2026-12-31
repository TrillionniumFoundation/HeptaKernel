# Pending-owners original compiler attempt 01: retained observations

The source committed at `02d30815b01161be8d8102f56dcf3a9b675f3f71` was sent twice to the original disjoint compiler `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`. Both actual invocations exited 0 with empty stderr and identical 4,232-byte output, SHA-256 `9f77bf63668004ff3ed916e7b03c9b1d58ed8fe1fea62d1be425f4089b6d1e0c`.

The retained tool result includes the complete observed compiler/ABI report. The two original pure ELF/ABI reader functions were selected by AST; no native execution module was imported. The observed object has a 2,712-byte text section, two ordinary five-word ABI records, and one rel32 call to the terminal-tables provider.

The ephemeral executor reset after packaging was observed but before any archive bytes were recovered. The packed 29-file, 1,003,450-byte payload was observed as 130,548 compressed bytes with SHA-256 `e50c82b34751fb9158669bdfaeb06eb1e77286300ef86c2b554b10f4038fd8f2`. That digest is an observation, not a retained archive. The original object bytes, raw invocation files and archive are unavailable in this checkpoint. The restore command was never dispatched. The post-reset probe confirms the original local root was absent.

This directory preserves the actual tool return, its observed report, the exact stored driver sources, and the explicit loss state. It does not reconstruct missing originals or claim archive restoration. Source-data validation was NOT_STARTED; link/complete-graph stack and runtime adoption remain unqualified. No compiler rerun, generated subject execution, guest, or hardware publication was performed to produce this checkpoint.
