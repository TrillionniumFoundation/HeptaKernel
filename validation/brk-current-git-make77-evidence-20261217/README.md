# Exact Git Make77 original artifact preservation

The original job `1a286f10470-774e-3f5a` completed with authoritative exit 0 and durable, complete output. Its original summary is `CURRENT_GIT_BRK_MAKE_AND_SAVED_CI_PASS` for source `5acb631c31252efc6cc7bcb46b34be48a49f307e`, tree `3a21e6057691613ff24665c1b0e9dbaa644cf5be`.

The fresh Make execution built the eight-object brk component graph, ran 191 native host calls in six histories, and ran four HIA guests with 94 brk calls, 28 physical transactions, 20 zeroed pages, 16 released pages, and eight actual page faults. The saved CI recorder introduced no additional native calls or guest boots. The original summary records 3,054 source files and 117 tools unchanged. These are the original Make77 results; the preservation process performed no kernel, native, Linux, Make, QEMU, or repository verifier execution.

## Exact preserved scope

Only these five roots were traversed. Their parent output directory was not enumerated.

| Scope | Files | Original bytes |
| --- | ---: | ---: |
| output77/brk-coordinator-native | 1,130 | 24,587,617 |
| output77/brk-coordinator-host | 269 | 6,748,135 |
| output77/brk-coordinator-guest | 334 | 40,493,163 |
| output77/brk-coordinator-ci | 1 | 5,138 |
| execution77 | 15 | 37,790 |
| Total | 1,749 | 71,871,843 |

All roots are beneath `/data/heptakernel-284970-build/brk-exact-git-5acb631-73`. There are 104 directory entries and no symlinks. Original project source, temporary directories, earlier attempts, `output77/brk-coordinator-linux`, and the subsequently created `output77/brk-coordinator-linux81` are outside this archive. Linux81 has its own later preservation task.

## Archive and verification

- Archive: `make77-original-evidence.tar.gz`, 3,423,717 bytes; Git blob `fde89287aad36cc9f09bd9192cb6537f78c37a9e`; SHA256 `538eb0396a97aa70578ae5600a830187c875aee0d9569cd00c46d6136d8c4b15`.
- Complete index: `index.json`, 1,502,361 bytes; Git blob `1464503aa7d3cd9db9aa5bad55abc0df6d352b91`.
- Preservation report: `report.json`, 12,087 bytes; Git blob `c28a418834ffc2793b9872d165e8cd7d308695bb`.
- Independent archive readback: `archive-readback.json`, Git blob `6d6ee1d8c292b42959e77a3a1de363990e817cae`.
- Every object readback: `object-readback.json`, Git blob `3874322b9b484f2c8a2a46cab4db0f9e4f255e29`.

The archive contains one exact copy of the index plus 373 unique content objects, totaling 374 members. The index maps every original path to its complete content and preserves its original stat metadata. Identical file bytes are deduplicated; all 1,749 original paths remain represented. To recover a file, select its `entries` record and read its `archive_member`. Directory records are also retained.

The archive was closed and independently reopened. Every object was streamed and compared byte for byte against the original file, with size, SHA256 and Git blob identities recomputed. All five source roots were then rescanned: the complete file set, bytes and recorded lstat metadata were unchanged. All four original reports were bound by their full byte identities while preserving their canonical recorded paths; the index records the explicit canonical-to-physical path mapping.

The independent evidence job is `1a2870bfb29-774e-406f`, exit 0, stderr 0, complete and durable. Its source, scope and exact request were saved to Git before launch. The archive and index were transferred using fixed file versions with at most two simultaneous H reads. Actual Git uploads returned the independently computed original blob identities. The complete index and report were fetched from Git and compared exactly. The Git text-fetch tool cannot retrieve binary gzip data; its explicit format error is preserved in `tool-observations.json`, and no binary readback claim is made for that text-only API.

## Qualification boundary

This is a byte-preservation checkpoint for the original component qualification. The original `default_syscall_12_route=false`, `full_hia_rewrite_complete=false`, and `full_linux_acceptance="HOLD"` remain unchanged. No default syscall12 integration or full Linux rewrite completion is claimed. Earlier failed Make74 and its diagnostics remain preserved in the preceding evidence commit.
