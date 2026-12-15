# Complete VM-request static pass after both frame repairs

Exact source: bed2a3866fc2cdb3492c8a151a2f79ae2524f94a. HIA SHA-256: a48d77d22c3bc8e250e5a54f2fd1b0866ae83a3f2be9365e0900501a378b2614. Both previous failures remain under their original identities.

The actual command ran from 2026-12-15T07:23:23.837383+00:00 to 07:24:54.996155+00:00, exited 0 after 91.1588462510008 seconds, and reported COMPILED. It completed 24 subject-object compilations and five original native gate calls, with all 192 source inputs and four unchanged whole providers bound. Original released producers were reused from their exact archive; new producer bootstraps were zero.

| Entry | Complete C | 3 × (C + 8) + 4,096 | Result |
| --- | ---: | ---: | --- |
| Request prepare | 20,008 | 64,144 | PASS |
| Request validate | 20,024 | 64,192 | PASS |
| Original state init, maximum of all 11 exports | 20,328 | 65,104 | PASS |

All eleven exports passed the unchanged 65,536-byte standalone policy. Capacity multiplier, reserve, external CALL slot, whole providers, gate, decoder and complete call graphs remain intact. Later full-image four-stack qualification remains separate.

Caller object SHA-256: cc891224570f18b37bf254b55dbda61cd5e0a4cf154304661574a60f21ca5c14. The full library is 240,312 bytes, SHA-256 7ee84e38e7973675c89b970eb27be4a78be8c65d9be0c25f9889d37bea259056. Root independently re-read every reported source and all 1,072 output files / 25,895,068 bytes after the builder's own verification.

The 5,670,592-byte complete archive has SHA-256 608a0b399a7d410bf21d4fcde9c29f3b7e74239f5c75e80ff61f460f756a5f84. Eleven ordered parts preserve all 1,281 original payload files / 49,399,277 bytes plus the manifest: 198 source snapshots, all native outputs, original command/stdout/stderr, stack/readback reports, materialization records and the full original producer ZIP. Every member and the complete reassembled archive were verified. Original reports are also available directly.

The host now pins all five actual objects. Its independent oracle changes only source/ABI identity constants; all relation functions and cases are unchanged. Its six static prerequisite blocks are exact copies of the revised compile workflow, requiring all five producers to be rebuilt at the same HEAD before any ordinary subject call. Cold host CI is pending; this complete prerequisite makes a separate redundant cold compile job unnecessary.

Subject-library loads, subject calls, physical operations and guests were zero in this local static run. Original compiler and gate native execution occurred. Full Linux acceptance remains HOLD.
