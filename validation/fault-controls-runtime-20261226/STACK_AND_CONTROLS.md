# HIA fault controls: machine stack and complete image controls

The additive runtime102 candidate passes the independent first-entry IST1 stack
proof and all six complete-image negative controls. The original checker remains
byte-for-byte unchanged. This package records static image and source checks;
actual exception guest execution is recorded by its separate campaign.

## Machine bounds

| Quantity | Bytes |
| --- | ---: |
| Independently reconstructed caller prefix | 103 |
| Original hardware and saved-register frame | 176 |
| Reserved control-register prefix | 32 |
| Actual helper wrapper transitive bound, before the outer CALL return address | 1,912 |
| Complete helper capture peak | 2,128 |
| Maximum complete fault-path peak | 3,984 |
| Required capacity: 3 × 3,984 + 4,096 | 16,048 |
| Unchanged fault-stack capacity | 16,384 |
| Remaining policy margin | 336 |

The helper, publisher and stop frames are sequential. The maximum therefore
uses the largest complete path, including its hardware frame, reserved prefix
and return addresses. The complete proof binds both ELF64 and ELF32 loaded
images, all 102 native objects, physical roots, descriptor inputs, exception
stubs, new capture labels, exact failure and success branches, and original
halt terminal.

## Completed validation

The unit suite passes 13 tests with zero failures and zero skips. It rejects
309 prefix-byte mutations across the two image forms and 28 symbol-binding
mutations. The actual locked-compiler helper analysis visits 374 instructions
in two functions. Additional controls cover invalid native entry points,
missing native spans, private frame over-allocation and under-allocation,
unbalanced returns, and cached baseline modules at a different source root.

The complete candidate and original baseline were verified before these six
independent controls changed copied images or bindings:

| Control | Required rejection |
| --- | --- |
| Narrow the capture result test to 32 bits | Exact caller-prefix mismatch |
| Route capture refusal into publication | Exact caller-prefix mismatch |
| Remove the helper from the native object inventory | Incomplete native export inventory |
| Remove the new refusal label from the physical binding | Missing HIA controls symbol |
| Increase the actual private frame from 1,776 to 4,096 bytes | Original capacity margin violated |
| Change helper text in only one loaded image | ELF64/ELF32 native binding mismatch |

Copied image identities and native text hashes were refreshed so these controls
exercise the relevant graph, byte and stack checks. No altered image was
executed. Original report, original images and control sources were reread.
Every fault-proof source input is retained in the candidate build's source
inventory, including the separate original and candidate roots.

## Evidence

`stack-controls-publication.json` is the compact publication index. It preserves
the original absolute artifact paths, byte counts and SHA-256 values, including
the complete candidate report, fault proof, real helper object, six altered
image records, code inputs and authoritative process result.

`image-stack-controls-report.json` and `stack-unit-report.json` preserve the
original reports byte-for-byte. The complete images, patch manifests and
physical bindings remain under the paths in those reports.

The default runtime selection remains unchanged and full Linux acceptance
remains HOLD. The source-only capture blocker is now backed by compiled native
code, complete image binding and a passing machine-derived stack bound.
