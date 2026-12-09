# Native partial-write publication: retained host evidence

The final `native-vfs-write-commit-host-r3` campaign is **PASS**. It qualifies
the three-object native publication entry with exact roots 136/4096/9024 and
full 64-bit results. Original request admission precedes copied-count
handling. A valid copied prefix is staged at offset zero and published
through the unchanged sequential owner, with all original request fields
restored before return.

The transport accepts general numerically valid source addresses. The
copied-prefix count remains a trusted caller assertion. This entry does not
copy from the numeric source address, authenticate the count or recover a
hardware fault. The caller must retain exclusive stable state across
admission, copying and publication.

## Final observations

| Observation | Count |
| --- | ---: |
| Complete independent graph/state comparisons | 2898 |
| Above cases also compared with a separately compiled original Core owner | 808 |
| Protected-memory calls | 55 |
| Exact actual Linux memfd/shmem comparisons | 128 |
| Positive partial writes within those Linux comparisons | 16 |
| First-byte `-EFAULT` results within those Linux comparisons | 12 |
| Sparse zero-copy size extensions within those faults | 3 |
| Normally returning compiled incorrect controls detected | 11 |
| Eager staged-read control detected by exact SIGSEGV | 1 |

Every directed call checks the full result, all three complete roots and six
canaries. The protected-memory worker covers entirely inaccessible staged
payloads on early refusals/zero prefixes, inaccessible copied-count metadata
on early admission errors, and 12 positive writes with only the claimed
prefix readable before a `PROT_NONE` page. The readable stage page is
physically read-only. Request restoration, source backing, complete state
and execution-pin preservation are checked.

The Linux campaign uses kernel **6.18.64** and verifies the memfd filesystem
magic as shmem/tmpfs. Its prefix assertions derive from explicit page
protections rather than Linux's returned value. Every case compares result,
complete file bytes, size and shared cursor. Records include kernel,
filesystem, source pointer/payload, initial file and both observations.

**Host-campaign guest executions: 0. Native copier fault recovery: not
implemented by this component. Full Linux acceptance: HOLD.**

## Sparse first-byte-fault counterexample

The first host campaign failed because its initial design assumed that zero
copied bytes always implied unchanged state. Linux shmem contradicts that
assumption. A six-byte file with a cursor at 17 and an inaccessible first
source byte returns `-EFAULT`, retains cursor 17, and extends file size to
17 with zero-filled intervening bytes.

The corrected native path publishes that hole and size change while keeping
OFD cursor/generation, request, staged payload and pin unchanged. It increments
the local inode change generation once when size changes. Non-sparse and
append-at-EOF first-byte faults preserve state. Overstated copied counts are
refused before any hole publication. A compiled control that omits this
publication is detected by the complete native state oracle.

`linux-reference/` preserves the complete pinned Linux 7.3.4 shmem and
filemap sources, their source receipt, the commit lookup and root/mm tree
responses. The final build reconstructs both Git tree objects and verifies
both complete source blobs against their tree membership. The original
commit-addressed root-tree response is retained even though its `sha` field
echoes the request identifier; the explicitly tree-addressed response is
the verified root-tree reference. These sources scope the zero-copy rule to
shmem/RAM-file bytes, size and shared cursor.

## Preserved attempts

| Directory | Original status | Outcome |
| --- | --- | --- |
| `native-vfs-write-commit-build-r1` | PASS | Initial composition compiled and linked; this was compile-only evidence before correcting sparse first-byte-fault publication. |
| `native-vfs-write-commit-host-r1` | FAIL | Directed and guard checks passed under the initial model; the actual Linux complete-file comparison rejected the missing sparse-hole publication. |
| `native-vfs-write-commit-host-r2` | PASS | Corrected shmem publication and all positive/negative host checks pass. |
| `native-vfs-write-commit-host-r3` | PASS | Same production HIA/object/text identities, with complete reconstructed Git-tree membership binding added to frozen inputs. |

The original failed report and its original HIA source remain failed and
unchanged in the archive. Counts above come only from the final campaign;
repeated qualification is not counted as additional coverage.

## Archive contents and readback

- `complete-evidence.tar.xz` contains every original regular file under all
  four campaign/build directories and the original Linux source-reference
  directory. It retains sources, objects, compiler streams, frozen inputs,
  independent observations, Linux observations and negative controls.
- `complete-evidence-manifest.json.gz` gives each member's path, original
  path, byte count, mode, modification time and SHA-256.
- `final-report.json.gz` is the byte-exact final host report.
- `summary.json` records final counts, command, source/object/text identities,
  source binding, original statuses and scope.
- `archive-verification.json` records all-member readback, original-file
  preservation and validation of all 75 final frozen inputs.
- `verify-evidence.py` checks the retained archive without executing its code.

The archive contains **2980 regular members**, totaling **74,687,819
uncompressed bytes**. Its compressed length is **750,752 bytes**, with SHA-256
`89ce0d56de9d2f069b5d1bee1fdf2bdecda14b247f1e9d040483d6dab49df159`.
Every member's bytes and mode were checked after packaging. Original bytes,
modes and modification times were preserved. No qualification was rerun
during packaging.

Run `python3 verify-evidence.py` in this directory to verify the archive.
The [component contract](../../docs/native-vfs-write-commit.md) gives the
precise error order, publication rules, ABI, reproduction command and
remaining integration requirements.
