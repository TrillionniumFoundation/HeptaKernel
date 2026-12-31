# Complete runtime107 boundary loop after the shared-schema fix

This is an additional actual compatibility gate for recovery d7e6699c5e85ceebe7d0dd3e15c3ccd5912706e4. The existing workflow's seven-script list was read from the modified YAML and matched exactly before execution in a separate AI395 candidate directory.

All seven original isolated Python command invocations exited 0:

| Test file | Actual cases |
| --- | ---: |
| test_hia_runtime105_checkpoint_v1.py | 28 |
| test_disk_init_uname_runtime107_ci_v1.py | 12 |
| test_archive_uname_runtime107_ci_v1.py | 14 |
| test_disk_init_uname_runtime107_qualification_v1.py | 25 |
| test_disk_init_uname_runtime107_reader_v1.py | 9 |
| test_disk_init_uname_runtime107_clock_v1.py | 12 |
| test_disk_init_uname_runtime107_shared_schema_v1.py | 11 shared-schema checks |

The original six unittest suites total 100 tests; the new schema script reports its 11 checks separately. The complete original stdout/stderr, argv, exit codes, durations and Python 3.14.4 identity are retained. Existing tests exercise their original metadata, archive, Git, clock and small host-process fixtures. They do not execute a kernel, HIA compiler or QEMU guest.

The base source is 2f614e31a1cd92ed36ce775cb3da91bedab6a7b5 with exactly the five source/test/workflow files from the shared-schema recovery overlaid. All 7657 candidate source files were byte-bound to the original Git tree or exact recovery blobs, and the complete source tree was unchanged after the run. Full observed filesystem modes are recorded separately from Git's executable-bit mode.

The capsule retains selected inspected/executed source files and the complete source/Git identity manifests; the remaining base files are supplied by that immutable Git commit. It does not duplicate the complete base checkout. The original durable host job request and exit witness are also retained.

The unchanged strict archive reader verified all 76 capsule members, 5607138 payload bytes, modes, hashes, and the entire XZ/tar end. Archive size: 1007468 bytes. SHA256: 90b8b05fcca7d6ead0aeb0a2f026594904e32f6d9f062198edb1c5b3c2bfe0f6.

This closes the requested existing-boundary-loop compatibility check. It does not execute or qualify the full runtime107 provider, images, four stack proofs, or 30-case guest matrix. Successful original runtime105 checkpoint admission and all original runtime107 production gates remain required. Full Linux acceptance remains HOLD.
