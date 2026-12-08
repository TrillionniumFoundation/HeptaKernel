# Native canonical ftruncate: retained execution evidence

This campaign qualifies one bounded native HIA ftruncate owner over the
8992-byte canonical VFS state or its 9024-byte executable-pin extension.
It does not qualify complete Linux ftruncate or whole-Linux acceptance.
The original base was `115181ff942ebbc2acf146d331a48ae518af41f8`.
The directory suffix follows the repository's UTC campaign naming convention;
the actual local campaigns ran on December 7 in America/New_York.

## Final results

- [summary.json](summary.json) records the scoped result and archive identities.
- [host-report.json](host-report.json) records 2326 complete-state calls,
  648 comparisons with the original native owners, 546 real Linux raw calls,
  35 protected-memory calls and 16 detected compiled controls.
- [guest-report.json](guest-report.json) records 22 PC/Q35 processes. All 22
  enter the actual file-backed executable before their declared result.
  Two positive guests observe 128 raw captures and 28 native truncations,
  including 26 after exec. The other processes provide six deliberate
  canary/pin/writer refusals and seven compiled controls on both boards.
- [native-load-readback.json](native-load-readback.json) independently checks
  all 19 final host object/shared-container pairs against their actual mapped
  native text. It invokes no HIA functions and adds no execution credit.
- [pinned-source.json](pinned-source.json) binds the retained
  [pinned Linux fs/open.c](pinned-fs-open.c) to its exact upstream Git blob.
  That source reference is distinct from the recorded Linux 6.18.64 execution
  host. No general executable-file `ETXTBSY` result is attributed to ftruncate.
- [full-acceptance-command.json](full-acceptance-command.json) records the
  final candidate's actual `make full-acceptance` exit 2/HOLD, with complete
  [stdout](full-acceptance.stdout), [stderr](full-acceptance.stderr) and
  [parsed report](full-acceptance.json). It counts 287 HIA and 40 non-HIA target
  source files; all 17 gates, 422 syscall rows and 347 source-family obligations
  remain pending. This is a candidate inspection, not new target execution.

The production source has SHA-256
`dd2d94fe126bccc8d594aec77bb5a1ed40bf6f261284b836da9aef24172b61fb`;
its 22411-byte native text has SHA-256
`f5dce1b7b57df8213be13fa8634faa8b5e6bf663966bc4e29de4a337c1ae1efe`.
The identical 3274-byte static ELF also runs after a real Linux `execve`, with
37 independently checked raw setup calls. Linux ends with the expected
unchanged alpha and one-zero-byte beta.

## Complete artifacts and prior failure

| Archive | File manifest | Retained payload files |
| --- | --- | ---: |
| [host-final.tar.xz](host-final.tar.xz) | [host-final-manifest.json](host-final-manifest.json) | 84 |
| [guest-final.tar.xz](guest-final.tar.xz) | [guest-final-manifest.json](guest-final-manifest.json) | 1698 |
| [development.tar.xz](development.tar.xz) | [development-manifest.json](development-manifest.json) | 2984 |

Each manifest records every regular file's exact archive path, byte count and
SHA-256. The archive includes source snapshots, generated input states, compiled
objects, linked kernels, raw process logs, complete before/after streams and
reports. All members were reopened and checked against their manifest after
packing. Final source snapshots include the Make target and workflow inputs.

The development archive retains the first passing host campaign, the first
**failing** guest campaign and the corrected second guest campaign. The first
guest failure was an independent control-predictor error: it expected invalid
FD ahead of negative length for the full-width-FD defect. The compiled defect
retained the earlier negative-length check and returned `EINVAL`. The predictor
was corrected; production HIA was unchanged. All preceding and failing process
artifacts remain present. Repeated passing campaigns do not enlarge the quoted
semantic coverage or erase that failure.

The final host and guest campaigns were run concurrently through their declared
Make targets. [The interface and reproduction guide](../../docs/native-vfs-truncate-syscalls.md)
describes exact admission order, immutable offsets, pin behavior and remaining
scope. The workflow is reproduction wiring; no remote Actions result is claimed.
The full Linux target remains **HOLD**.
