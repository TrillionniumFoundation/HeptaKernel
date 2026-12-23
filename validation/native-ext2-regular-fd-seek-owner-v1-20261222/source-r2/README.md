# Typed regular-file seek: 128-function source repair

This capsule preserves the source-r2 cohort published at
1fd77c93a5f3ecce4b19bc696bec2f17e6b1c502. The previous 129-function source
exceeded the unchanged Disjoint ordinary payload limit of 128 functions.
The separate source-r1 and first compiler-refusal capsules remain intact.

The repair merges metadata validation into the regular seek helper and
keeps the pure position helper unchanged. The resulting module has
128 functions, including 125 complete unchanged functions from the
126-function regular-stack parent, eight dispatcher edits and two new
private helpers. Complete module inversion and the fixed original
compiler-capacity contract were checked by the retained source tests.
No compiler, lock, instruction budget or stack policy was changed.

## Original source execution

The original source-audit job 1a2a0ab2a8e-d253-e559 exited 0 and passed
14 source tests. Its complete 1297-byte stdout and 1693-byte stderr are
retained with the original request, launch, exit and witness files.
The original preparation job 1a2a0aa8d5c-d253-e547 and code-publication
job 1a2a0abf793-d253-e586 also exited 0 without cancellation or timeout.

The recorded pure HIA source interpreter was compared with independent
signed mathematical arithmetic on 35154 full-width boundary vectors and
24576 exhaustive small-domain vectors, totaling 59730. These are source
interpretation checks, not compiled HIA calls or an exhaustive u64 proof.
The same run retained 152 seek model goldens, 181 unchanged regular
goldens and two continuous model lifecycles of 25 and 23 steps.

The source observer recorded 29 actual project inputs. Its complete
345-file preflight inventory and source snapshots are preserved with
their original bytes and modes; inventory reads are not test coverage.
The capacity check reports 128 functions and 590 blocks against the
fixed limits of 128 and 1536. Its 3854-instruction count is explicitly a
nonempty indented IR-line upper bound, below the unchanged 8192 limit.

The published source-checkpoint blob is
8ab547d0fe9d8585ca5ef092c2a13c8a3309cb80. The earlier read-only capacity
diagnosis is preserved verbatim as blob
8f2d37c2099d26899e16b4218aa012fb4ae78ca8. That diagnosis identifies the
contract overrun and the compiler's actual refusal branches; it does not
claim to have instrumented which predicate the failed r1 process reached
first.

## Complete retained evidence

The archive includes all 345 original source files, the three complete
task directories, all three original durable job directories, both
published checkpoint/review files, the actual Git read responses and
this packaging program. The first TAR member is manifest.json.
Every following member is a unique regular file with complete bytes,
SHA256, Git blob identity, mode and original source path.

Readback decompresses every member, compares complete content and mode
to its frozen original, and rereads every original after packaging.
archive-index.json binds the embedded manifest. The packaging job's own
future terminal records are preserved separately in
pack-command-records.json.

This packaging operation runs no source tests, HIA compilers, gate,
subject code, privileged code or guest. The source cohort itself also
has zero compiled HIA or native semantic calls. The independent r2
object graph and subsequent native semantics require their own evidence;
this capsule does not claim their completion or default-kernel adoption.
Full-Linux acceptance remains HOLD.
