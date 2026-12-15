# Runtime98 original-artifact readback: observed result

Source `eafdc2e0c435fc327da6d5f39eda0612d9233232` passed the dedicated
[read-only job](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49450336629/job/152221920219)
on 2026-12-15. Its reader completed in 53.80621025399999 seconds; the complete
95-second job also passed an independent data readback and artifact upload.

The full evidence is in
[validation/runtime98-original-artifact-readback-20261215](../validation/runtime98-original-artifact-readback-20261215/README.md).
The original reader design is unchanged in
[runtime98-original-artifact-readback.md](runtime98-original-artifact-readback.md).

## What the new observation resolves

The 35,658,974-byte report inside the exact original 4ae ZIP has now been read.
It confirms the real stop call target is `native_disk_init_stop_start`, with
the original `native_disk_init_stop_report` retained as its provider.
Both original ELF sections agree with the recorded five call-site bytes and
address. The old test's direct-provider assertion is therefore contradicted
by the actual archived image and report; this conclusion no longer depends
only on reading current source.

The full 1,778,159,362-byte original ZIP matches SHA256
`373ac8142b4a4ac8d372db8d4eba0376bbd7929e78c2df67a856de1686261172`.
All 94,876 members were streamed and checked by CRC32 and SHA256, totaling
9,155,772,738 uncompressed bytes. Every one of the 486 original source inputs,
19,283 runtime-manifest rows and 98 ordered object identities was checked.
511 selected original members were retained and independently re-read.

## What remains failed or unexecuted

The original 4ae aggregate job remains FAIL. Step 31 (positional-provider
qualification) and step 32 (final coordinated runtime receipt) remain skipped.
No stop-path or coordinated-summary report exists in the original artifact.
The separately successful stop-start binding and other archived partial
reports do not close those missing runtime gates.

The original complete boot/fault/syscall proof objects were retained, with
required/reserved values 65,344/65,536, 16,048/16,384 and 172,048/262,144 bytes.
They were not recomputed by this diagnostic.

No author, compiler, decoder, provider, native subject or guest was run in the
readback. The historical overall guest count is unknown. Runtime qualification
remains false and full Linux acceptance remains HOLD.

The new complete readback artifact is
[16838245771](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49450336629/artifacts/16838245771),
1,912,843,732 bytes, SHA256
`8509706d00e40f93c573204839ba8b8e87dda28a0a4492bfb1345581c1825cbb`.
Its identity is bound to both the Actions API and the complete upload log.
