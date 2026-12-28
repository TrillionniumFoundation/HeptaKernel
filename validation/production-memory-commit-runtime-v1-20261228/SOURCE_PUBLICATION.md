# Cold memory publication: source and build delivery

The cold-start HIA memory-success wrapper has been composed into the actual
104-object production image. The builder completed successfully and the
independent ELF binding suite rejected all **176** modified image/report
controls: 150 single-image cases and 26 paired-image cases.

This commit publishes the eight frozen implementation/documentation files
and the exact build/archive receipt. The complete binary archives have been
validated on the execution host; transfer of their remaining parts to GitHub
is still in progress at this source-publication checkpoint. The receipt's
absolute archive paths describe retained host files, not downloads included
in this commit.

The composition retains all 103 previous native objects and adds the
qualified HIA memory-success object. The full-width nonzero return guard is
preserved. The phase-2 store moves from assembly into HIA and is performed
only on successful memory admission, before paging or user execution.

| Actual output | Identity |
| --- | --- |
| Complete BUILT report | 7,505,232 bytes; SHA-256 `5c3dc502851a6d3a486f9c1dc5dcbbcf9def3cd8c43a52794a4458b2d1c10db2` |
| 64-bit linked ELF | 2,543,080 bytes; SHA-256 `95b9a074c7856b5df90c63e77562c2e1b90cf9f5b70d4c0ac68312aff6b5ea82` |
| Bootable 32-bit-format image | 2,537,556 bytes; SHA-256 `37801a1cbb9b31cd7ae9309ecde7176c3abf9a777dd05adf4e32e1cef2fa5c03` |
| Actual ELF control report | 502,815 bytes; SHA-256 `a2a7000a6af16a530b5e7f2ecc8cfc7d562c4874224728fbb46a5a9908c3524a` |

All four original stack provers accept the actual 104-region image:
boot requires 64,912 of 65,536 bytes; fault requires 16,048 of 16,384;
syscall exit and callback finish each require 172,672 of 262,144.
The original build attempt and historical missing-input recovery records
remain separate from the successful second build.

The successful composition job is `1a2bc306a8b-49c7-6f2d`; the actual ELF
controls job is `1a2bc42e114-49c7-7233`. Both returned exit zero with complete
durable output. Building this composition and running its data/ELF controls
adds zero HIA compiler processes, native subject calls or guest executions.
Earlier component-native qualification retains its own execution attribution.

The new image is **BUILT**, with `runtime_qualified=false`. The independent
fresh default-entry pipeline and its 24 new guests receive separate evidence.
This source commit does not change the default Makefile; its current published
production entry remains the previously qualified 102-object route. Full
Linux acceptance remains `HOLD`.
