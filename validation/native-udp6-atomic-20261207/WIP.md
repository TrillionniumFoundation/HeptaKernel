# IPv6 UDP atomic fragment implementation checkpoint

Status: WIP — NOT compiled or validated. The execution environment went offline before the local patch could be applied. This commit preserves the candidate HIA source for recovery; it is not acceptance evidence.

Scope: accept a single immediate IPv6 Fragment header whose offset and M flag are zero, ignoring reserved fields on reception per RFC 8200 section 4.5; validate the entire enclosed UDP echo datagram independently per RFC 6946 section 4; emit an ordinary UDP6 reply with the Fragment header removed. Non-atomic fragments, other extension chains, socket ABI and reassembly remain unsupported. Requires independent byte-oracle, boundary, guard-page, mutation, and real PC/Q35 e1000 validation before integration.

References: https://www.rfc-editor.org/rfc/rfc6946.html#section-4 ; https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5 ; https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1
