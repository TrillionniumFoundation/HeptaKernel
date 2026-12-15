# Complete original VM-request static failure

The exact source b9be24059e10ce2f1ec2b9949b3c2bcfc122b348 was not qualified. [Original run 49479035237](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49479035237), job 152317679676, completed FAIL at the complete five-object static component step. Original producer and gate execution remain in the recorded job; the subject shared library was not loaded and no subject entry was called.

## Exact failure

All eleven complete export graphs were retained before aggregate rejection. The two request exports exceeded the unchanged 65,536-byte standalone budget with capacity multiplier 3, reserve 4,096 and one external CALL return slot of 8 bytes:

| Export | Analyzer bytes C | 3 × (C + 8) + 4,096 | Excess |
| --- | ---: | ---: | ---: |
| request prepare | 21,192 | 67,696 | 2,160 |
| request validate | 22,120 | 70,480 | 4,944 |

The other nine full export bounds passed. The limiting allowed C is 20,472. Original state initialization remains 20,328 / 65,104, with only 432 bytes of reserve beyond the fixed policy requirement. No bound, provider, export, proof graph, gate or loader was removed to produce this failure record.

The five original object compiles and final prelink gate succeeded before stack aggregation. Reference reports retain state 12 object compiles / 3 original gates and map 2 / 1; the component retains five twice-reproduced objects (10 compiles) / 1 original gate, giving 24 / 5 observed in these nested records. This is not a final COMPILED receipt. Object hashes from this failed graph must not authorize a host behavior run.

## Complete artifact preservation

Artifact 16851278710 is the original unmodified 21,295,238-byte ZIP, SHA-256 4be592d04e97c3f2adade37723fc4dbcaf07b1d351c71f5a21975232f989ad84. All 3,961 members and 109,428,081 expanded bytes were read and hashed. The ZIP is preserved in 41 ordered parts. Concatenate parts in parts/index.json order, verify every part, then verify the whole ZIP length and SHA-256 before reading members. complete-artifact-inventory.json.gz records all original member identities. Native report, full eleven-export stack report, failed component command/stdout/stderr, API records and original job log are also directly accessible here.

static-diagnostic.json contains data-only objdump reads of five original function prologues and the original library identity. It records zero subject calls and zero guest entries. It does not relabel the original FAIL as PASS. package-evidence.py is the actual packaging/diagnostic source; temporary download URLs and credentials are excluded.

The evidence materialization report separately records removal of an accidental extra final newline from six local text copies. The final original API/log/receipt bytes were verified against the previously captured lengths, SHA-256 and Git blob identities. The original ZIP was not changed.

Full Linux acceptance remains HOLD. Request stack repair and a new complete static pass are required before any new request host behavior qualification.
