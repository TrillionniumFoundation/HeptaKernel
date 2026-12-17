# Count-read: bind the original two-compiler observer to saved qualification

## Scope and current state

This package prepares the ordinary count-read observer for a later, separately reviewed compile-only operation. It binds existing source-model and saved-data results to the original observer. It does not run that observer or produce a machine object.

The new source is `tools/check_linux_percpu_counter_read_objects_bound.py.in`, Git blob `bac053ca64fabc82da8bf939411a16ed5f8711f0`, 41,658 bytes, SHA256 `426da664d4cb70347503284969e922ad00237c764c266b98b21f0fa725dc9d3c`. Its sole change from the complete 41,596-byte `bccb776740a40360265b38ea1d5ee19f404f50f0` template is:

```python
PREREQUISITES_SHA = 'b36884512cf723cf755ac8e320946992622fed26788f311efdb4ac1a0740f4b6'
```

Replacing that one assignment with `PREREQUISITES_SHA = None` recovers the original complete source byte for byte. All 16 top-level definitions and the whole definition suffix are unchanged. The original template, including its historical pending docstring, remains intact; the bound file retains that docstring as part of the required one-literal relation. This document and the qualification descriptor state the new binding accurately.

The frozen qualification is `compatibility/linux-percpu-counter-read-compile-prerequisites.json`, Git `c78c8ea0806709eeb5bb19dd96e9b521b9f72cdf`, 3,402 bytes. No original HIA, ABI, model core, model recipe, compiler, lock, allowlist, source catalog, helper, restorer or limit was rewritten.

## Existing actual reports

| Existing result | Exact identity and observed scope |
| --- | --- |
| Source-model run | Run 50028407932, job 154219545078, source commit `b0b47767909a99b32fe58ca137d7e80849a0a701`; official run and job completed successfully. |
| Original model report | `0dfa94616e140aef7f8e7caed2f6a8ed2d4b1b9e`, 18,246 bytes, SHA256 `be6a0cfc2f9e0c72e60abab892ba6898af977b069171514bd26d7f7202da2deb`; 1,080 public source entries and returns, plus six refusals before entry, for 1,086 attempts. |
| Saved-data review run | Run 50042163283, job 154266859331, source commit `128ffbd407bdadd1006c3cf4d771010224e6499b`; official run and job completed successfully. |
| Original saved-data report | `a1c27941eac3e3435d3ed8b2419b03488460ce19`, 16,306 bytes, SHA256 `58fc0744d63c73e6b7044dabf90fd90fbcf82934d52b2a970c4b17a26c9b02c2`; all 1,086 saved records and 2,172 original ledger events checked by the original reader. |

These are original raw reports, not newly synthesized summaries. The qualification fixes their complete byte identities. The saved-data report names the exact original model report in `original_model_receipt`. The recorded source-model structure is four functions, 16 blocks, 71 statements, four internal call sites and zero imports. It comes from the original model receipt; this binding preparation did not run a parser.

The model used the original `17640f77dd5ccaeb1a67042ca2006145cf1b286d` core with its unchanged 2,000,000-step and depth-32 limits. The model has exactly 19 source inputs: the original 18-input set and the original `07d3ba97b118ee5e5527a475d13b1b05acf84aaa` driver. All 19 identities agree with the unchanged compiler source catalog.

The original model custody review `2c5fc7099df2ea266cc88f2367122cd7e7f334b4` and saved-data custody review `42f7104bdec3456f159821091397fd7dd5f8e826` are preserved. The separate root custody review `54b306a436f087a261f20d247d2e166b97636ac8`, 49,464 bytes, records `COMPLETE_ORIGINAL_SAVED_REVIEW_CUSTODY_PASS` after full readback of both packets, the 1,086 records, 2,172 ledger events and official run evidence. It is now bound as additional evidence metadata. The independent review of this new bound source is still a separate pending receipt in this package; no new compiler execution is implied.

## Exact evidence input view

The immutable original model archive contains 51 regular members. The immutable original saved-data archive contains 42 regular members. Both complete packets remain preserved. The observer needs the following exact input view:

| Destination under a fresh evidence root | Files | Source |
| --- | ---: | --- |
| `source-model/` | 24 | The original model's 23 artifact-inventory entries and its original raw `report.json`. |
| `saved-review/report.json` | 1 | The original saved-data report at archive member `review/report.json`. |
| Total | 25 | 2,162,037 original bytes, all with original mode `0600`. |

The model driver is already one of the model's 19 input copies. It is not an additional restored file. The unchanged observer later retains an additional driver snapshot in its own output; that existing output behavior does not change the 25-file input view.

The complete path-to-member, identity and mode table is in `compatibility/linux-percpu-counter-read-compile-evidence-restoration.json`. The table was compared with the original raw model artifact inventory, both original archive manifests and the original saved report. No selected original file was reserialized or rewritten.

Before future selection, a restorer must verify the complete original base64 transports, complete gzip identities, gzip CRC32 and ISIZE, and every original member identity and mode. Selection occurs only after the complete 51-member and 42-member packets pass those checks. Member paths must be normalized, unique and safe; nonregular archive content must be rejected. Selection must use explicit members and must never execute archive content.

The original model gzip is 617,294 bytes, Git `277e3fcde6cab85b34678da2facfa59d1751c478`. Its complete original base64 transport is `ac896f1bb37bf4f773bd533b9d3fd229d1ac5bee`. The saved-data gzip is 1,606,916 bytes, Git `61513819a1b940e340fe34d93ffbc3e4156326bf`, SHA256 `5b63bd39ed08d279984ec82e00a4f6539d8e3fa7c573c465df8d63c33f02424b`. Its complete base64 transport `a7f036c50e7045055eb10a42563ac05765507409` has been read back in full and decodes to that exact gzip. The saved-data binary Git object was created from those original bytes. Its committed path `validation/linux-percpu-counter-read-saved-review-ci-50042163283/evidence.tar.gz` was subsequently fetched directly with base64 encoding at exact commit `982c85f051b6f3d6d6af3290869d4be3db4c6f2c`. All 1,606,916 decoded bytes match the original log export and base64 transport. The complete Git/SHA256 identity and the explicitly checked 60-column LF transport framing are recorded in `bb16449c8c6d234107c89ee7b80e6caaa3e03433`, 3,735 bytes. This readback did not execute archive contents. The original Actions outer ZIP was not needed for the complete log-exported inner archive custody and is not claimed to have been downloaded.

## Unchanged compiler contract

The original source catalog is `compatibility/linux-percpu-counter-read-compile-inputs.json`, Git `16cb48b233f42cab1be0403f61a05930f6a475dd`, 15,872 bytes. Its 34 fixed inputs total 1,272,390 bytes. Every fixed input was read in full and matched its frozen byte count, SHA256 and Git blob identity during this preparation.

The original `1c4428deba4c90d10159d0b0e405b1edd75a105e` views-toolchain restorer and its schema are unchanged. The observer still requires all 43 original toolchain files and exactly two calls to the original 810,457-byte views compiler with SHA256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`. Each original compiler call retains its 120-second timeout, empty PATH and C locale.

The same two four-word exports, `[readbuf, mutbuf] -> u32`, effects mask 14 and original views profile remain fixed. The prospective ABI metadata is two HIALVW01 records totaling 672 bytes. This is still a source expectation; this package contains no newly compiled object or observed machine metadata.

The observer still requires complete equality of its two compiler stdout objects, canonical ELF/metadata inspection, the saved `original.o`, all four compiler streams, all initial input copies, all 43 toolchain files and the final raw report. The complete final input and output readbacks and failure cleanup are unchanged. Its catalog's 74-file successful-output count is a prospective source calculation, not an observed result.

## Limits of the result

The two original exports project supplied eight-byte captured count values. The positive-count clamp is the explicitly selected SMP projection; the separate UP mapping retains its original return. The binding does not observe a live READ_ONCE count, prove a build configuration, authenticate caller selection, or establish CPU, lock, IRQ, migration, atomicity or SMP authority.

The only newly prepared material is source and qualification data. There were zero new Python AST operations, HIA parser calls, fixture enumerations, source-model calls, saved-reader calls, restorations, compiler calls, linker calls, native entries, provider entries, library loads, guest entries, CI runs or ref changes. Future actual compiler evidence and runtime integration remain separate. Full Linux acceptance remains HOLD.
