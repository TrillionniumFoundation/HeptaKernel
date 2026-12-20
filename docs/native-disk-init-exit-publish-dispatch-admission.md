# Terminal publication after HIA callback dispatch

The 89-object exit-publication component and its original ABI remain unchanged. Starting with runtime98, the HIA callback dispatcher owns classification of the bridge result. The bridge's full 64-bit result is transported in R9; classification retains the original low-32-bit status semantics. The dispatcher emits the canonical terminal action 16, and the assembly action selector compares all 64 bits before entering the original process_exit publisher.

The first complete runtime98 link exposed an obsolete assumption in exit_publish_binding: it still expected the earlier EAX comparison at bridge_call_return. The retained failed image instead begins that site with MOV R9,RAX (49 89 c1). Its actual action selection starts 35 bytes later at callback_dispatch_call_return with 48 83 f8 10 74 1f. The old check correctly stopped the build before a runtime result could be accepted.

The repaired binding authenticates the complete existing 72-byte dispatcher transport in both ELF containers, then binds terminal publication to that transport's actual full-width action selector. The original publisher arguments, native call, full-width failure guard, process and runtime views, halt sequence, ownership and stack reservations remain unchanged. The report distinguishes terminal_bridge_status_bits=32 from terminal_bridge_transport_bits=64 and terminal_action_status_bits=64, and explicitly records that the legacy direct bridge branch is not selected.

The original exit-publication campaign still contains 53 static rejection controls. Its terminal status, condition and target controls now mutate the corresponding immediate, branch opcode and displacement at the actual action selector. The separate dispatcher campaign continues to bind all transport instructions. The legacy97 completion fixture retains its original direct bridge classification and remains a separate historical test.

A fresh complete image build and the existing runtime campaigns are required after this source change. A successful static check of the retained failed image does not add native calls or guest boots and does not by itself qualify the complete runtime.

