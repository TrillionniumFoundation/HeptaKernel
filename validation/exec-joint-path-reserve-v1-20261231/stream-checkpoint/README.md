# Joint caller completed process streams; full archive pending

This checkpoint preserves the complete returned stdout/stderr bytes, launch records and terminal process-status observations for setup, two-call compiler smoke, source smoke, the original failed full test and the final successful full test. These are tool observations and byte streams; they are not labelled as the original host process files.

The final full run passed 50 cases (48 fixed-source cases and two detected source weakenings), with 256 PMM boundaries: 247 actual original-PMM source interpretations and nine explicitly modelled refusals. Seven actual shadow-source calls were interpreted. The previous full run stopped after 27 passing cases because the test expected -EIO for an existing original-owner -ENOMEM path. The original failure, test and nonzero exit are retained. Only two expected-result lines changed.

The final caller HIA remains 17ac4ff1, identical to the actual compiler stdin. The compiler supervisor reported two identical 54104-byte objects and zero compiler exits; complete compiler artifacts remain on the host. The root joint gate uses the explicitly frozen original test db20d26a fixture, while the corrected final suite is 23ca42a0. These identities are not conflated.

Full case bytes, provider traces, ordered writes, compiler artifacts and bounded source inputs remain at the host path recorded in summary.json. The AI395 tool interface became unavailable while preparing the packaging script. The pending-pack files are unexecuted draft fragments, not a completed archive or a readback result. Complete archival and strict restore remain pending. No duplicate test, generated subject, guest or hardware publication was started.
