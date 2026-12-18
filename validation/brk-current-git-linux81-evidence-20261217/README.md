# Exact Git Linux81 original artifact preservation

The original job `1a287135f71-774e-40ae` completed with authoritative exit 0, stderr 0, and durable complete output. Its exact 10,553-byte summary has status `CURRENT_GIT_BRK_LINUX_MAKE_AND_SAVED_READBACK_PASS`, Git blob `387b1c7c309ce3ba2126294f0f9dceed2b5770ca`, and SHA256 `5c9639bda420189585d625bb72e14d1ae5c76ed05a666d7bbcf20b11202f5472`.

Linux81 used source `5acb631c31252efc6cc7bcb46b34be48a49f307e`, tree `3a21e6057691613ff24665c1b0e9dbaa644cf5be`, and the separately preserved Linux Make entry `76493eecb47a510c1d23bb56b0760a4389b2a288` from commit `aacaf602b5a9ac723d84607e34bed2ec2b667286`. The external Make entry itself is inside the archived execution81 directory.

## Original execution results

| Observation | Original count |
| --- | ---: |
| Linux host observer processes | 2 |
| Host target brk calls | 47 |
| Host setup brk queries | 2 |
| Pinned Linux boots | 4 |
| Pinned target brk calls | 94 |
| Pinned setup brk queries | 4 |
| Actual pinned SIGSEGV observations | 8 |
| Original Make77 HIA guest records reverified | 4 |
| New HIA guest boots | 0 |

Both the fresh Linux Make target and the saved Linux Make target exited 0. The original run reports 3,054 source files and 117 tools unchanged. It reused the already qualified selected Linux reference and the existing Make77 HIA reports. It did not rebuild native HIA code.

The original summary preserves the resource distinction: the HIA fixture has a 32-page pool, while Linux receives 32 additional pages in its `RLIMIT_DATA` allowance. The authored large requests are refused by both profiles, but exact resource exhaustion thresholds are explicitly not claimed equal. Input plans contain no expected responses. No observation algorithm is changed by this preservation task.

## Exact archive scope

Only these two completed directories were traversed:

| Root beneath /data/heptakernel-284970-build/brk-exact-git-5acb631-73 | Files | Original bytes |
| --- | ---: | ---: |
| output77/brk-coordinator-linux81 | 345 | 10,103,826 |
| execution81 | 16 | 45,898 |
| Total | 361 | 10,149,724 |

There are six directory entries and no symlinks. No parent output directory or Make77 output tree was traversed. Project sources, earlier Linux attempts and execution80 are outside this archive. The earlier request80 remains a separate historical record; this archive makes no claim to resolve its historical execution outcome.

The exact recorded Make77 summary and four report identities are compared with the previously frozen records from evidence commit `942030a468c988d68e633a72239bb2d7fb09dad0`. This relationship is retained in the index. The two campaigns remain separate archives.

## Complete artifacts and byte verification

- `linux81-original-evidence.tar.gz`: 1,526,242 bytes; Git blob `adce80ecd8d931bb4fa8bbee924fa23cd706369f`; SHA256 `2c0ce501e570bcdada6d0e9fe1500e406ab5ee5971860d47734c8bd85e6c98ad`.
- `index.json`: 414,734 bytes; Git blob `235c39cd1acae4db3936d1437bd9ccf656dfb0f6`.
- `original-linux81-report.json`: the exact 712,895-byte campaign report; Git blob `4c4ed44a7930569071264bcef725d83517100db9`; SHA256 `9aaae2decbd4fbd55b6b02162ba46a3940454e507736d42b2b99295f7b475460`.
- `report.json`: preservation report, Git blob `f53eccb246fcf6ebbfcec1340c3cfbe22ed413f4`.
- `archive-readback.json`: Git blob `836c3c203ab4b1b642350190323e4d2a04c89525`.
- `object-readback.json`: all 341 content-object verifications, Git blob `6eed03c34b0d02129d92b7d8a3e865277f320e82`.

The archive has 342 members: the complete original index and 341 unique content objects. The index maps all 361 original file paths to exact content and records their original metadata. It also preserves the directory entries. To recover an original file, read the member identified by that entry's `archive_member`.

The archive was closed and independently reopened. Every object was compared byte for byte against its original file with size, SHA256 and Git blob identities recomputed. Both original roots were rescanned afterward; the file set, full bytes and recorded lstat metadata were unchanged. The original summary, campaign report and external Make entry were separately rebound after archive creation.

The evidence job `1a287212bed-774e-413f` also has authoritative exit 0, stderr 0, and durable complete output. Its driver, scope and exact request were saved to Git before launch. All uploaded archive/report identities matched their independently computed original Git blob identities. The complete index, preservation report, original campaign report and original summary were fetched from Git and compared exactly. Fixed-version transfer reads used no more than two concurrent H calls.

## Qualification boundary

This preservation job ran no native compiler, HIA code, Linux observer, QEMU, Make target, or repository verifier. The original `default_syscall_12_route=false`, `full_hia_rewrite_complete=false`, and `full_linux_acceptance="HOLD"` remain unchanged. This is original component evidence, not default syscall12 integration or full Linux acceptance.
