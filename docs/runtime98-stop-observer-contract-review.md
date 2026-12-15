# Runtime98 stop observer contract review

This source-only candidate follows the actual failure of source `4ae54efdf34ccb95401f1f1810d31331fe3efb00`, retained in evidence commit `3e976daf912eb7e5304973317bb942f2713a99d0`. It changes the stale direct-call interface assertion and preserves every existing byte, frame, return, root and hardware observation. It has not been compiled or executed, and no workflow has been triggered.

## Caller and provider identities

The runtime's historical `stop_report` call-binding role now targets `native_disk_init_stop_start`. The original `native_disk_init_stop_report` remains the coordinator's full, separately bound provider. The candidate requires both exact identities and equality between the current and historical binding receipts. It also checks the coordinator's two roots, 16-byte call alignment, full status transport, and original RSP/R12 restoration. The old target string is not accepted as an alias for a site that no longer calls it.

The test now retains the original fault-publisher receipt and requires its exact `[208,256,512]` roots, 176-byte saved frame, 32-byte temporary control prefix, release before fatal status, and unchanged full diagnostic forwarding. These are already strictly verified by the producer; the added checks make the observer's assumptions explicit.

## Complete frame and stack mapping

| Existing observation | Current source relationship | Candidate treatment |
|---|---|---|
| 176-byte saved frame | Fifteen GPR words, normalized vector/error, and hardware frame remain unchanged | Exact existing bytes and RSP comparison retained |
| 256-byte fault record | Publisher copies frame from capture offset32, control words from capture offset0, and preserves tail48 | Same expected bytes; attribution label says HIA-published |
| Original fault RSP F | F=fault_top-176; temporary controls occupy F-32..F and are released before stop | Same F and alignment assertion retained |
| Saved R12 | Stop wrapper PUSH writes F-8, then preserves that stack pointer in R12 | Same exact word and final register checks retained |
| Coordinator return address | Alignment moves call stack to F-16; direct CALL writes its return atF-24 | Historical return label remains real; message identifies coordinator |
| Lower half of IST stack | The unchanged16KiB /3x+4096 policy allows maximum4096; original4ae measured3984 | Original8192-byte zero comparison retained |
| Runtime phase/status/stopped | Fault publisher owns phase15; stop coordinator owns status24 and stopped120 | Original complete runtime-state expectation retained |
| Final debug bytes | The original provider emits the same66-byte phase/status line | Exact entire message retained |

Both calls return before the final wrapper restores F and the old R12. The test does not pretend to observe the original terminal's private return-address slot. The retained 176-byte frame sits above both temporary call stacks, and its whole-byte comparison remains intact. The final48 bytes of the fault record retain their original initialized value; no new zeroing behavior is invented.

## Remaining observers and execution boundary

The existing user-program author, hardware-event parser, case inventory and all post-event comparisons are unchanged. The `observe` function differs only in two descriptive strings. Callee-saved register checks, whole syscall stack, captured frame, initial VFS state, TSS/IDT, paging, loader-alias retirement, CR3, PIC/timer, user context, ELF pages, allocated user roots, immutable runtime bytes and read-only disk checks remain in place.

The root-level static bound retained from the failed source is3984 bytes, requiring16048 of16384. It is evidence about that original source and complete static image, not a PASS for this candidate. No limits, expected result, forbidden condition or existing case was relaxed.

No syntax interpreter, compiler, native object or guest has been executed for this candidate. Existing exception stimuli have not been generated, expanded or newly run. Dynamic qualification and the full97-target runtime98 matrix remain pending/HOLD. Source compatibility alone cannot exclude a later independently observed failure.
