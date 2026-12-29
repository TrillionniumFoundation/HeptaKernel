# Exec capture v1: return-status and reused-work contract

This addendum clarifies the frozen v1 ABI field `capture.no_ready_magic_on_error`. It changes no HIA source, ABI, native record, saved-reader result or archive.

## Mandatory consumption rule

A caller may consume a capture only when **the return value of the current invocation is exactly zero**. It must then validate the expected ready header and use the private result associated with that invocation. A nonzero return invalidates consumption of that invocation's output, even if the workspace already contains the READY magic from an older success.

Do not treat the presence of READY alone as success. Do not treat a stale header as a result for the new raw frame. The u64 status encodes negative errno values; equality with zero is the success check.

## Early refusal preserves the supplied workspace

The frozen export `native_disk_init_production_exec_capture_v1` has this ordering:

1. `start` checks root lengths 160, 65,600 and 8,768. A mismatch goes directly to `invalid`.
2. `number` reads raw RAX, masks its low 32 bits, and requires syscall 59. A mismatch also goes directly to `invalid`.
3. Only `initialize` clears the workspace and takes the new raw-frame snapshot.
4. `invalid` returns -EINVAL without receiving a workspace parameter or writing it.
5. The final `publish` block writes READY and then returns zero.

Consequently, a shape or syscall-number refusal leaves the supplied workspace unchanged. If that storage held an old READY header before the call, that header can still be present after the refusal. This is intentional early-refusal preservation, not a new successful publication.

After initial admission and workspace clearing, an error returns without the final publication and the magic remains zero. These two error classes have different output-preservation behavior.

The frozen boolean `capture.no_ready_magic_on_error=true` must therefore be interpreted as **this failing invocation does not newly publish READY**. It is not an unconditional assertion that every failing invocation leaves the memory word at offset zero equal to zero.

## Static source basis

The source identity is:

- File: `src/disk_init_production_exec_capture_v1.hepta`
- SHA-256: `de2d19a878a4c5e576de42125bcd50351c839fdb7133eddf3a9070a0c08b9e7d`
- Export blocks: `start`, `number`, `initialize`, `publish`, `failed`, `invalid`

In this exact source, both early refusal branches precede the sole initial `buffer.fill_range` in `initialize`. The `invalid` block consists of the -EINVAL constant and return. The READY constant and final write occur in `publish`. This ordering supplies the static basis for the reused-work consequence above.

## Existing qualification boundary

The published 191-call campaign did **not** include a deliberate test that feeds a previously successful READY workspace back into a shape or syscall-number refusal.

Its 138 main inputs use deterministic pattern-filled workspaces. The other capture inputs come from those same generated cases or fresh inaccessible mappings. A successful earlier capture output is not used as the next invocation's input workspace. The inaccessible-root controls retain completion/status only and receive no input-byte observation credit.

The existing tests verify early-refusal output preservation for their actual inputs, and verify failure publication behavior after initialization. They do not establish an additional native stale-READY reuse result. No such test result is invented by this addendum.

Default runtime integration remains separate work. Its owner must check the current return status before copying argv, envp or the captured window into a private exec plan.
