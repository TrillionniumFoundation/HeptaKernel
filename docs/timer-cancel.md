# Native indexed timer cancellation (experimental HOLD)

Under an exclusive owner and disjoint caller buffers, the request is two little-endian u64 words: expected generation and row index. State is generation, count, then 128 deadline/token rows. Reply is four u64 words: status, next generation, removed token, removed deadline. The exact-generation index identifies a row even if tokens are repeated. Every active row is validated before mutation; compaction is stable and the vacated tail is cleared. No generation wrap. Refusals preserve state; 1 short reply, 2 invalid shape/index/malformed active state, 3 empty, 4 index outside the active count, 5 stale generation, 6 exhausted generation.

This is not a concurrent timer queue or Linux cancellation API. No task wake, timer IRQ, ownership authority, atomic publication, or Linux gate credit. Existing append/pop and all production locks remain unchanged.

Local actual native qualification, two byte-identical reports: 1474 cancellation ABI calls and 17664 mixed append/pop/cancel and replay calls per repeat. Full state, reply, input, canaries and guard pages verified. Two independently compiled mutants (wrong selection and lost generation) detected. Compiler b78a0a4475f71c027d86e2221737e052ad5dba6711eac3a4ddf6e9faeba775bd is the experimental #965 compiler, not the production lock. The new hosted workflow rebuilds the original locked compiler, reruns original pop and append/mixed tests, and repeats cancellation campaigns. Hosted qualification remains pending at publication.

Native cancellation source/object/text SHA256: 48e888ee08f4613f769189d9908e5cb3af86b8a7e6d7e475d7569fe1307d5f2a / ca1d223c2f197eef2c4385f380a7d0830f4128769f754c1c59572547e7cad4eb / 260b941783e0c9da0b9d0cd5d19964ccd8beef3c48fa787a3b93ac3df68af04f
