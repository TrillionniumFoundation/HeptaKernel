# Runtime98 binding and verifier-order repair

This candidate follows `ecdaed28fe709ce37977edf7c6cd151a414c8ec8` and the exact two-site test repair `d0817c061b4731b4d5e08ffee429af78b8c746b2`. The former full CI failed in `test_disk_init_pages_start_runtime_binding.py` while constructing the control inventory: it referenced the removed `paging_reload_arguments_site`. It did not complete the runtime matrix.

## Real paging activation sites

The retained pages-start test still has 62 controls. Its alias reload root now selects `paging_activate_arguments_site + 15`: the displacement of the expected-CR3 third ABI word, after the existing seven-byte observation-pointer and five-byte observation-length setup. The guard selects `paging_activate_call_return + 7`. The production alias binder already reaches `paging_binding` and `paging_activate_binding`, which verify these exact arguments, call and full-width status guard in both original images. The retired assembly labels remain absent. No runtime subject or instruction encoding is changed by this test repair.

## Early metadata refusal with complete successful verification

The runtime verifier now checks mandatory proof metadata before rereading the native graph. All 43 moved source lines retain their exact conditions. One additional membership check requires the five existing stack-policy input paths; the original complete source inventory and all byte/hash rereads remain later in the verifier.

All three actual proof recomputations remain in their original late region and original boot/fault/syscall order, after the complete native, source, image and binding checks. There is no early success, reused cached proof, removed assertion, altered artifact check or relaxed threshold. The original 23 cache controls are unchanged. Error precedence may change when more than one input is invalid.

The recorded AST comparison confirms every original top-level verifier statement remains with its original multiplicity, the only additional statement is the redundant membership assertion, and all other module AST is identical. It parses Python and compares source structure only: it does not execute a verifier, native subject or guest and does not prove the runtime matrix passed.

The change implements exactly the prior read-only draft `7c3b4847fa08d0a9ff6844844e25052fe9bc84d1`. Original builder SHA-256: `0dcda6a2ad358c8b4e46ce42316cc35a1360115cc031ec7d8d0baaccbc68649e`. Reordered builder SHA-256: `a69ad1e216f4b3e205d271251c4eb14c239cfbafbb1a4a19d1997c813987ff56`.

The original fixed 65,536-byte boot, 16,384-byte fault and 262,144-byte syscall/IRQ stacks, with 3 times measured demand plus 4,096 bytes, are unchanged. Full current-source CI must still execute all retained controls, positive checks and runtime tests. No speedup is claimed before that actual run. Full Linux acceptance remains **HOLD**.
