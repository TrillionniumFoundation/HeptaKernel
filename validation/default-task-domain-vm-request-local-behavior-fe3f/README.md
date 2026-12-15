# Request ordinary behavior: complete local execution

Source snapshot: fe3f64cc127fb49acb3c44c65b00292d8ec4cca4. All 212 host source files match the separately successful 657106 cold-CI request closure.

Three actual commands passed on 2026-12-15 UTC: preparation 08:06:43.848687–08:07:13.867298; ordinary host 08:07:13.870658–08:09:48.697726; independent saved-byte replay 08:09:48.702339–08:11:07.675565. The host made 4600 attempted/returned calls; replay made zero additional calls.

Complete roots, address continuity, guards, dormant roots and all attempt/return/retirement journals passed strict EOF replay. Counts: 2120 prepare, 2480 validate, 1296 reuses, 12504 allocations, 4152 lifetimes; 3016437208 payload and 3532800 guard bytes, plus separately recorded dormant bytes.

Twenty-one ordered parts reconstruct the 10810960-byte tar.xz, SHA-256:
afdebe83e66f64ed8e1f2a99e4444ca481750a981a53e0d003660933fde0ed74.
All members, modes, hashes and ordered parts were reread. It preserves 447 original payload files/76399628 bytes: complete host/preparation outputs, their source snapshots, commands and exact execution/packaging scripts.

The exact complete native reference is already preserved in a4e9e9e8fbb534ce0f84c888ed1ab6a25560df12 under validation/default-task-domain-vm-transition-local-static-fe3f64cc-failure. Its archive SHA-256 is 063f39e352d8c68a6fb8335de42daa4c31e43c8031846279b99e002f3f588b25. The native-output/request-reference/ subtree has 1073 files/26684892 bytes; every byte was independently reread and matched against that archived manifest. No build was repeated.

The local run had zero fresh producer bootstraps; its independently qualified original reference retains 24 compilations/five gates. Two independent 4600-call runs remain separate. Host-qualified is true, runtime-qualified false, full Linux acceptance HOLD. Modified source identities require their own qualification.
