# PMM packed-weight native qualification

The dedicated Make targets stage the exact six-object PMM integrity test from the repository. The HIA objects are already compiled and pinned. The test links those original objects with the fixed C harness, checks every linked object and metadata byte, and compares the complete native transcript with the independent fixture oracle.

## Run from the repository

```sh
make prepare-pmm-bitmap-weight
make test-pmm-bitmap-weight
```

The preparation target copies and verifies 34 fixed files without starting GCC or native code. Its default output is `build/prepare-pmm-bitmap-weight`. The test target uses a separate fresh directory, `build/test-pmm-bitmap-weight`.

A completed or failed directory is retained. To run again, choose another output:

```sh
make test-pmm-bitmap-weight PMM_BITMAP_WEIGHT_OUTPUT=build/pmm-weight-next
```

The wrapper accepts `--repository` when the input checkout is separate from the wrapper:

```sh
python3 -I -S -B tools/run_pmm_bitmap_weight.py \
  --repository /path/to/HeptaKernel \
  --output /path/to/fresh-output --prepare-only
```

## Fixed inputs and toolchain

`tools/pmm_bitmap_integrity_weight_native.json` names every source, fixture, original object and prior compile receipt by full byte length, SHA-256 and Git blob identity. The wrapper admits only those 32 files plus the fixed observer and its configuration, then stages an isolated 34-file checkout. Files elsewhere in a normal repository do not enter the observer's strict input inventory.

The configuration also fixes the measured Linux x86-64 Python 3.13 and GCC 14 toolchain bytes, including assembler, linker, cc1 and collect2. A different binary fails the identity check. The wrapper uses the original resource and process supervision helpers, with a 128 MiB total physical-file budget, 64 MiB per-file bound and 2 GiB address-space limit. The observer has a 600-second wall limit; the enclosing wrapper allows 660 seconds for its child and 750 seconds overall.

The test performs one GCC version query, one C build/link and one native harness run. It does not invoke the HIA compiler. Each saved HIA object retains the original compile or retained-provider provenance recorded by the configuration.

## What the test exercises

The linked graph contains six original objects, 12 exports, six imports and seven external HIA CALL relocations. Its combined metadata is 5,952 bytes.

The original 608-row PMM fixture remains intact and contributes 3,648 direct calls across its placements and baseline/candidate entries. The packed-weight fixture adds 8,488 direct calls. The two parts total 12,136 direct calls and a complete 6,073-line expected transcript.

The packed implementation reads an exact `ceil(nbits/8)` extent. The original word-based weight provider is compared on the complete-word prefix, while a separate per-bit oracle checks the packed tail. Zero-length, tail-bit, guarded placement, read-only memory, original PMM status precedence and malformed metadata cases are included. The byte reader rejects 57 fixed metadata mutations or unsupported old-reader signatures; mutated objects are never executed.

## Results and preservation

The outer `report.json` describes staging and the wrapper result. The observer writes `run/report.json`, its original command receipts, whole stdout and stderr, the linked harness and all copied inputs. The wrapper accepts success only when all three original commands finish with exit code zero and empty stderr, all 12,136 entries pass, and the original inputs and tools are reread unchanged.

The wrapper preserves completed and failed output directories and does not retry automatically. Before admitting a result, its dedicated Linux subreaper enumerates only its own children, verifies each child through PPID and pidfd identity, and terminates and reaps any remaining descendants. Unknown ownership or incomplete closure prevents success. Unexpected descendants after nominal success also make the wrapper fail. If the child stops before a complete report is admitted, the outer native-run count remains unknown instead of being reported as zero.

The cleanup repair passed four controlled Python-child cases using the unchanged original process helper: normal completion, timeout with a separate-session writer, budget refusal with a separate-session writer, and normal parent exit with a surviving writer. All three surviving children were observed before cleanup and then killed and reaped. Foreign-owner and unknown-owner controls sent no signals. The [complete original results](../validation/pmm-weight-build-entry-cleanup-8180/original-controlled-report.json) and both earlier failed attempts are preserved. These tests did not start the wrapper's staging or native campaign.

The first standalone observer campaign passed with report blob `0687325f4781e8ad9800cf550efa239d1a5cd593`. The Make wrapper's separate preparation check passed with report blob `6f9a58c73cf74183d7cd78ae4f35d5b699aac006`. The wrapper's acceptance predicates were checked against the complete standalone report. That native campaign was not repeated to test the wrapper.

This target qualifies the fixed PMM and packed-weight objects. Kernel activation and whole Linux acceptance remain separate gates.
