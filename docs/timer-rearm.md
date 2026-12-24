# Native exact-generation indexed timer rearm (experimental HOLD)

Request: three little-endian u64 words (expected generation, active row index, replacement deadline). State: generation, count, 128 deadline/token pairs. Reply: status, next generation, unchanged token, previous deadline. On success, only the selected deadline and generation change; the row order, count, token, inactive bytes and canaries are unchanged. Even an identical replacement advances generation exactly once. Full active-row validation precedes writes. Status 1 short reply, 2 malformed shape/row or out-of-domain deadline/index, 3 empty, 4 index outside active count, 5 stale generation, 6 generation exhausted. Refusals preserve state.

Exclusive owner and disjoint request/reply/state buffers are prerequisites, not enforced concurrent ownership. This does not implement a Linux timer API, IRQ-driven wake, SMP queue publication, or any Linux acceptance gate.

Actual desktop qualification with experimental #965 compiler (not production lock): two identical reports, each 5546 direct ABI calls, 17668 mixed append/pop/cancel/rearm and replay calls, guard pages and full byte oracle. Two separately compiled mutants (lost deadline update and lost generation) detected. Initial generation script quoting error retained. Hosted workflow rebuilds original locked compiler and retains pop/push/cancel qualification, plus two rearm campaigns.

Source/object/text SHA256: 674f1dc8ed0b3c53adfa33111b62eee28a1ffff65ee0fcc53a7dd0808ef3209e / 9e18c5651300309c4a4390f2e2ff4aae856a69d57e759b50a4872270b1c6598d / b72f3aaecdef0f9307b73dc8d25303effa24ee0e2beedbc58690a3c15ea0594d
