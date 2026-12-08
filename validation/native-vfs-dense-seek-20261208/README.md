# Retained native dense-seek qualification

This directory preserves the standalone native HIA DATA/HOLE provider's exact
development and final host evidence. Full Linux acceptance is **HOLD** and
this campaign records **zero guest executions**. The provider's scoped
contract is documented in [native-vfs-dense-seek-syscalls.md](../../docs/native-vfs-dense-seek-syscalls.md).

## Final result

Final run `native-r3` passed 5,577 complete request/reply/state comparisons,
including 760 original-scalar comparisons, 264 persistent calls, and 848
actual Linux calls. The Linux calls have 2,544 additional live-cursor probes.
Fourteen independently compiled incorrect variants return normally and are
detected. Protected memory adds 20 new and 18 inherited boundary calls, eight
inaccessible-tail calls and six inaccessible shape preflights. Read-only
state covers 14 of the new boundary calls; that subset is not an extra total.

The Linux-only independent reference has 4,080 cases across memfd, tmpfs and
ext4 and retains contrasting sparse-file observations. It is not additional
native HIA coverage. Both the reference and native/Linux comparison executed
host kernel 6.18.64; the pinned Linux 7.3.4 source was inspected, not booted.

## Contents

| File | Role |
| --- | --- |
| `receipt.json` | Final source/native identities, scope, counts, exact command and archive identity |
| `qualified-report.json.gz` | Complete final r3 report, including all incorrect variants and full differing states |
| `qualified-originals.tar.xz` | Every r1/r2/r3 output, input snapshots, native/control objects and shared libraries, complete call traces, independent reference, pinned compiler and packaging script |
| `artifact-index.json.gz` | Per-member name, length, mode and SHA256 for that archive |
| `pinned-linux-read_write.c` | Unchanged full primary Linux source at the pinned commit |
| `linux-source-basis.json` | Source commit/blob/SHA256, relevant functions and the Linux lock binding |

The archive contains **188 files**, **17,266,631 uncompressed bytes** and
**1,145,228 compressed bytes**. SHA256:

`17da6c6787da22a681117e9e386bb270e592422778fa2be8189df4b9b1f87a9f`

Every member was read back from the finished compressed archive and compared
against its recorded length and SHA256. Both compressed JSON files were read
back and compared with the original structures. The packaging script is
retained under `packaging/` inside the archive.

## Original failure and successive passes

`runs/native-r1/` remains a FAIL. Its exact test source attempted to decode a
zero-length request while selecting legacy cases; Python raised before that
case could invoke HIA. The report and all observations completed before the
exception are retained. This harness failure is not described as a kernel
defect or silently converted to a pass.

`runs/native-r2/` contains the successful run after adding the missing length
guard. `runs/native-r3/` additionally freezes the original owner/flag source
files and verifies the repository's Linux source lock. All three original
reports, test-source versions, bytes and traces are retained. R2 and r3 repeat
the same behavioral scope and must not be added together.

Each `complete-call-observations.jsonl.gz` records whole saved requests,
initial replies, before-state, actual full return/reply/state and independently
expected reply/state. Complete-state comparison is not inferred from a few
selected counters.

The new source's SHA256 is
`ab197d36b2ef825f03d375ebc46fcd04d931a0f705b7a81704c8de3252dfa12a`.
Its object SHA256 is
`dce6661045f25604acb867800ef124010b8e0c276be0f172157e5e415ba32e78`.
The original scalar source and historical finite-origin evidence remain
unchanged. Sparse extents, persistent filesystems, concurrent OFD ownership
and actual-guest adoption are not established by these host results.
