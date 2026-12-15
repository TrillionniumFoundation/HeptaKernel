# Independent review of the mapping malformed-case expectations

Candidate: `aeae4fc530d733e8a3f6ece377deafe10413c880`. This is a source-only peer review, with no model or native execution.

The two literal corrections are required by the existing provider contract. E820 validates every extent before checking attributes; `(UINT64_MAX,1,2,0)` therefore returns raw status 6. The reservation provider rejects a zero-length module with the same raw status. The unchanged RAM wrapper maps nonzero values other than 5 to full-u64 `-EINVAL`; `-EIO` applies only to a zero raw status with an inconsistent complete reply. Both existing pure oracles already implement that rule.

The case file changes exactly two expected numbers, affecting four rows because each fixture covers prepare and check. The host changes exactly one source hash. HIA, ABI, both oracles, all fixtures and full-root comparisons, the six actual object pins and the complete static workflow are unchanged. Counts remain designed 7,940 rows, 528 reuses, 23,292 allocations, 7,748 lifetimes and 48 dormant retirements. Only literal return arithmetic changes: -EINVAL 448→452 and -EIO 6,720→6,716. This arithmetic is not a model execution result.

Root reported that the original full preparation stopped at `ram/map-malformed/prepare`, exit 1, 11.4537 seconds, with zero subject calls. That original failure remains separate. The adjacent malformed-module expectation was found by source review, not by claiming it was reached in the failed run. Corrected complete preparation and ordinary behavior remain pending at this peer boundary.

The review retains exact source identities and complete relevant provider/protocol source text. No shell, Python, parser, model, compiler, gate, subject, guest or ref change was performed by this reviewer. Existing commits `306f795c` and `4bb5af5a` remain tied to their earlier source identities.
