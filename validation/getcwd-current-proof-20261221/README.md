# Current owned-getcwd callback and transport proof increment

This increment retains the actual additional callback proof on the 102-object
image and adds the complete default-transport validation command. It does not
promote offline source tests into a completed fresh runtime proof.

| Evidence | Result and scope |
| --- | --- |
| Actual callback proof | Complete owned-current syscall prior recomputed; its canonical JSON digest matches immutable R2. All original callback checks and margins preserved. |
| Callback stack | Maximum 59,984 bytes; required 184,048 bytes with the original threefold margin and 4,096-byte reserve; configured 262,144 bytes. |
| Actual callback refusals | 12 parsed-image copy mutations rejected across both ELF formats. The real images and all 553 frozen inputs remained unchanged. |
| Callback source tests | 12 passed. |
| Transport source and admission tests | 16 passed, including actual ELF call-map refusals and a source dependency changed after the prerequisite verifier. |
| Exact five added CI commands | All passed locally; 28 tests, zero kernel or guest execution. |
| Independent ROG source recovery | Both authors, the same 28 tests and CLI help passed; source hashes match the published files. |
| Complete fresh 102-image transport invocation | Pending the fresh source build. The command and tests are present; this checkpoint does not claim that execution. |

The transport source author extracts all 29 three-argument image bindings from
the fixed default verifier. Twenty-six original functions are called unchanged.
The three bridge-sensitive functions retain their full original bodies under
an exact inverse, with an independent call map and two explicit bridge labels.
The verifier combines those bindings with four static stack proofs. Every image
source dependency is merged into its own proof inventory, snapshotted before
the call, and checked again afterward. The new regression demonstrates refusal
when an image-only dependency changes after the original verifier returns.

## Complete evidence

`callback-evidence.tar.xz` has 234 regular members. It contains the complete
proof and driver, immutable linked report, both ELF images, 215 actual proof
sources, execution receipts, all recorded refusal results and the ROG test
logs. `CALLBACK.md` describes its exact scope. `verify_saved.py` independently
checks the archive contents, retained hashes, original-source inverse, stack
arithmetic, original R2 prior digest and successful process record without
executing project code or starting a guest:

```sh
python3 -I -S -B validation/getcwd-current-proof-20261221/verify_saved.py \
  validation/getcwd-current-proof-20261221/callback-evidence.tar.xz
```

`offline-added-tests.tar.xz` retains every stdout/stderr stream from the exact
five newly added CI commands, the complete test report and member hashes.
`archive-readback.json` records the root's complete compressed-chunk and member
verification. Saved-evidence replay is reported separately from a new proof.

The actual callback stage did not repeat the complete original 101-object
compiler/verifier chain; that prerequisite is retained in the R2 image evidence.
The separate complete transport CLI requires the full current-image verifier
before its additional bindings. The inherited standalone callback CLI still
uses the original default-runtime route; the new transport CLI is the explicit
current-image entry point.

The default runtime, mixed-profile gate and complete Linux acceptance remain
open. All reports retain their exact execution counts and `HOLD` status.
