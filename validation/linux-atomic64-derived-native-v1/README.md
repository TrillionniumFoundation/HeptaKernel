# Six atomic64 derived helpers: complete native evidence

The correct HIA library passed its first actual native matrix against the pinned original Linux C functions. The ABI is the original source-stage snapshot; [qualification.json](qualification.json) records the later execution.

| Variant | Original native report | Actual HIA returns | Actual original-C returns | Observation |
| --- | --- | ---: | ---: | --- |
| Correct six helpers | PASS | 13,634 | 13,634 | 1,170 sequential pairs and 20 eight-thread trials |
| inc_return returns old value | FAIL | 1 | 1 | f0 returned 0 instead of 1 |
| andnot omits complement | FAIL | 2 | 2 | f5 changed the complete page incorrectly for a zero mask |

The two negative reports remain FAIL. The separate campaign records CONTROL_REJECTED_PASS after checking their precise failures, actual return counts, original-C page contents, source/build/library identities and complete loaded-image custody. Campaign totals are 13,637 HIA returns and 13,637 C returns. Internal HIA CAS retries are not counted as additional ABI calls.

## Recorded attempts

The first environment attempt compiled the C reference once, then failed before loading either library because its Python 3.12 fcntl module did not expose F_SEAL_SEAL. Its worker recorded zero HIA and C calls. The campaign remained FAIL with unknown aggregate native counts because its full readback was incomplete. All reports and raw streams remain unchanged.

The successful r2 campaign used the explicitly selected /usr/bin/python3 (3.13.5) and the identical frozen driver. It reused the original correct HIA build, compiled the two erroneous sources twice each, and compiled one C reference for each variant. Including the earlier correct build and failed environment attempt, the complete history contains six HIA compiler invocations and four C compiler invocations.

## Complete capsule

[native-r2.tar.xz](native-r2.tar.xz) contains 407 regular files and 107 directories, 36,172,547 payload bytes. Its 452,208 archive bytes have SHA-256 afa9a0c31ac41b1d369d8863326427f45c415eb5d20c02bac138b88c73a73b0e.

[index.json](index.json) binds every member, payload hash, Git blob hash and exact file mode. The capsule includes both environment attempts, all three HIA builds, the original compiler inputs, original Linux headers and exact fallback bodies, the driver and C transport, the full plan, raw sequential pages, all parallel return arrays, complete retained libraries, before/after loaded text, receipts and command streams. Every member was read back against the original bytes and mode before publication.

## Restore and reread without native execution

From a repository checkout:

```sh
prefix=validation/linux-atomic64-derived-native-v1
/usr/bin/python3 -I -S -B "$prefix/restore/replay_native_capsule_v1.py" \
  --archive "$prefix/native-r2.tar.xz" \
  --index "$prefix/index.json" \
  --output /tmp/heptakernel-derived-capsule-review
```

The destination must be new. The restorer pins the complete archive, index and original driver, restores exact bytes and modes, then calls the original build-admission and saved-return/page reader through a bounded historical-path mapping. Process launch, dlopen and memfd creation are disabled during this replay. The actual portable replay restored all 407 files and reproduced all three saved results with zero new compiler invocations or native calls.

The first portable-reader attempt rejected the 15 legitimate mode-0600 compiler input files before extraction. Its source and stderr are retained under restore/. The final reader preserves those exact original modes and verifies the complete observed mode distribution.

## Scope

This is a host native differential qualification for inc_return, dec_return, fetch_inc, fetch_dec, andnot and fetch_andnot on owned, eight-byte-aligned coherent writable RAM, using pinned x86-64 Linux functions from revision 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. It checks all 64 value bits, arithmetic wrap, neighboring bytes, concurrent return ranges and per-thread order, and the distinct-bit old-value chain.

Guest executions are zero. Production integration and a general weak-memory-model proof are not claimed; full Linux acceptance remains HOLD.
