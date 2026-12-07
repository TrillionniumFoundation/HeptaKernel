# IPv6 UDP atomic fragment checkpoint

Status: host-qualified; real e1000 device validation PENDING. This checkpoint is not whole-target acceptance evidence.

The actual locked Core compiler produced the HIA objects and passed the standalone and composed atomic-fragment campaigns, the inherited UDP6 and six-protocol regressions, 164 protected-page calls, and all ten compiled mutation controls. `host-before-device.json` contains the original report, source and native object/text identities. Linux raw-socket execution returned EPERM and is recorded as BLOCKED; it is not credited as a Linux receive comparison.

Scope: a single immediate IPv6 Fragment header whose offset and M flag are zero. Reserved fields are ignored on reception per RFC 8200 section 4.5. Complete enclosed UDP echo datagrams are processed independently per RFC 6946 section 4; replies contain no Fragment header. Non-atomic fragments, other extension chains, socket ABI, timer-based reassembly, and interrupt service remain unsupported in this campaign.

References: https://www.rfc-editor.org/rfc/rfc6946.html#section-4 ; https://www.rfc-editor.org/rfc/rfc8200.html#section-4.5 ; https://www.rfc-editor.org/rfc/rfc8200.html#section-8.1
