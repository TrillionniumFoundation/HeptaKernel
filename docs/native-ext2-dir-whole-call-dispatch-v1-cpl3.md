# Single-dispatch whole-call CPL3 transport

The successor has its own deterministic assembly/linker fixture and trace
version 2. The original whole-call CPL3 fixture, source and original
qualification are unchanged and remain independently executable.

The transport uses the new six-register-word User-view interface:
image pointer/length, 123,040-byte context pointer/length, and owner
pointer/length. The raw 160-byte capture frame is the contiguous trailing
sibling of the original 122,880-byte system root; both have one shared outer
guard pair. It copies the actual Capture frame into that sibling, makes one
direct dispatcher call, and copies the final raw frame back only on COMPLETE.
FATAL stops and all other dispatch refusals fail closed; the transport never
supplies a synthetic raw result or selects a private stage. The 1,024-probe
limit belongs to the existing HIA dispatcher.

The new source-exact transport suite assembles real objects for all ten
retained original CPL3 cases. It checks the seven direct external relocation
sites, binds all six argument register-load bytes to their expected values,
asserts no predecessor begin/copy/probe/replay import in the assembly, checks
the exact contiguous context section, and rejects two actually assembled
wrong-ABI/extra-native-call controls. The original 15 dispatcher source
controls also pass.

```sh
python3 -I -S -B tools/author_ext2_dir_whole_call_dispatch_v1_cpl3_fixture.py --check
python3 -I -S -B tests/test_ext2_dir_whole_call_dispatch_v1_cpl3_transport.py -v
python3 -I -S -B tests/test_ext2_dir_whole_call_dispatch_v1_source.py -v
```

This is source and relocatable-transport qualification only. It does not
claim an executed HIA graph, a linked mixed-profile image, a guest boot,
a native call, observed internal stages, default-runtime integration or full
Linux acceptance. Those require separate linked graph and real guest receipts.
